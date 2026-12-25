from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import AuditOutcome
from ..schemas import CaseIntegrityReportOut
from ..storage.evidence_store import EvidenceObjectStore
from .audit import RequestMeta, append_audit_event
from .cases import get_case, list_case_evidence
from .custody import verify_custody_chain
from .evidence import verify_evidence

REPORT_VERSION = 1


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def compute_report_hash(report: dict[str, Any]) -> str:
    """Hash the report body without ``report_hash`` using canonical JSON."""

    payload = {key: value for key, value in report.items() if key != "report_hash"}
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def run_case_integrity_check(
    db: Session,
    settings: Settings,
    store: EvidenceObjectStore,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    actor_user_id: uuid.UUID | None = None,
    meta: RequestMeta | None = None,
) -> CaseIntegrityReportOut:
    """Verify every linked evidence original and its custody chain for one case.

    Each linked evidence record is decrypted and re-hashed through the same
    path as ``POST /evidence/{id}/verify``, which appends a ``VERIFIED``
    custody event and an ``evidence.verified`` audit event. The custody chain
    is then verified. The dated report is returned with a SHA-256 hash over
    its canonical JSON body, and a ``case.integrity_checked`` audit event is
    recorded. Originals are never changed.
    """

    set_tenant_context(db, tenant_id)
    case = get_case(db, tenant_id, case_id)
    links = list_case_evidence(db, tenant_id, case_id)
    generated_at = utcnow()
    results: list[dict[str, Any]] = []
    failed_evidence_ids: list[str] = []

    for _link, record in links:
        try:
            verification = verify_evidence(
                db,
                settings,
                store,
                tenant_id=tenant_id,
                evidence_id=record.id,
                actor_user_id=actor_user_id,
                meta=meta,
            )
            digest_matches = verification.digest_matches
            computed_digest = verification.computed_digest
            failure_reason = verification.failure_reason
            original_preserved = verification.original_preserved
            verified_at = verification.verified_at
            custody_event_id: uuid.UUID | None = verification.custody_event_id
        except AppError as exc:
            digest_matches = False
            computed_digest = None
            failure_reason = exc.code
            original_preserved = record.original_preserved
            verified_at = utcnow()
            custody_event_id = None

        chain = verify_custody_chain(db, tenant_id, record.id)
        evidence_passed = bool(
            original_preserved and digest_matches and chain["valid"]
        )
        if not evidence_passed:
            failed_evidence_ids.append(str(record.id))
        results.append(
            {
                "evidence_id": str(record.id),
                "title": record.title,
                "content_type": record.content_type,
                "sha256_digest": record.sha256_digest,
                "size_bytes": record.size_bytes,
                "original_preserved": original_preserved,
                "digest_matches": digest_matches,
                "computed_digest": computed_digest,
                "failure_reason": failure_reason,
                "verified_at": _iso_utc(verified_at),
                "custody_event_id": str(custody_event_id) if custody_event_id else None,
                "custody_valid": bool(chain["valid"]),
                "custody_checked_events": int(chain["checked_events"]),
                "custody_head_sequence": int(chain["head_sequence"]),
                "custody_head_hash": chain["computed_last_hash"],
                "custody_first_invalid_sequence": chain["first_invalid_sequence"],
            }
        )

    verified_count = len(results) - len(failed_evidence_ids)
    failed_count = len(failed_evidence_ids)
    payload: dict[str, Any] = {
        "report_version": REPORT_VERSION,
        "case_id": str(case.id),
        "case_number": case.case_number,
        "case_title": case.title,
        "case_status": (
            case.status.value if hasattr(case.status, "value") else str(case.status)
        ),
        "generated_at": _iso_utc(generated_at),
        "generated_by_user_id": str(actor_user_id) if actor_user_id else None,
        "valid": failed_count == 0,
        "evidence_count": len(results),
        "verified_count": verified_count,
        "failed_count": failed_count,
        "evidence": results,
    }
    draft = CaseIntegrityReportOut.model_validate({**payload, "report_hash": "0" * 64})
    report_hash = compute_report_hash(draft.model_dump(mode="json"))
    report = CaseIntegrityReportOut.model_validate(
        {**payload, "report_hash": report_hash}
    )

    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="case.integrity_checked",
        resource_type="case",
        resource_id=case.id,
        outcome=AuditOutcome.SUCCESS if report.valid else AuditOutcome.FAILURE,
        actor_user_id=actor_user_id,
        details={
            "case_id": str(case.id),
            "case_number": case.case_number,
            "valid": report.valid,
            "evidence_count": report.evidence_count,
            "verified_count": report.verified_count,
            "failed_count": report.failed_count,
            "failed_evidence_ids": failed_evidence_ids,
            "report_hash": report_hash,
            "generated_at": _iso_utc(generated_at),
        },
        meta=meta or RequestMeta(),
    )
    return report

