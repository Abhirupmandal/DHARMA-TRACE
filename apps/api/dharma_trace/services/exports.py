from __future__ import annotations

import hashlib
import hmac
import io
import json
import uuid
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import (
    AuditOutcome,
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceRecord,
    User,
)
from ..storage.evidence_store import EvidenceObjectStore
from .audit import RequestMeta, append_audit_event
from .auth import confirm_reauthentication
from .custody import append_custody_event
from .evidence import get_evidence, load_verified_original

EXPORT_VERSION = 1
EXPORT_SIGNING_KEY_ID = "export-hmac-sha256-v1"
SIGNATURE_CONTEXT = b"dharma-trace:export-package:v1:"
MANIFEST_NAME = "manifest.json"
ORIGINAL_NAME = "original.bin"


@dataclass(frozen=True)
class EvidenceExport:
    package_bytes: bytes
    file_name: str
    package_id: uuid.UUID
    package_hash: str
    sha256_digest: str
    custody_event_id: uuid.UUID


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def export_manifest_payload(manifest: dict[str, Any]) -> dict[str, Any]:
    """Return the hashed and signed part of an export manifest."""
    return {
        key: value
        for key, value in manifest.items()
        if key not in {"package_hash", "signature"}
    }


def compute_export_package_hash(manifest: dict[str, Any]) -> str:
    return hashlib.sha256(
        _canonical(export_manifest_payload(manifest)).encode("utf-8")
    ).hexdigest()


def compute_export_signature(settings: Settings, package_hash: str) -> str:
    return hmac.new(
        settings.checkpoint_key_bytes,
        SIGNATURE_CONTEXT + package_hash.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def _custody_event_document(event: EvidenceCustodyEvent) -> dict[str, Any]:
    event_type = (
        event.event_type.value
        if hasattr(event.event_type, "value")
        else str(event.event_type)
    )
    return {
        "id": str(event.id),
        "tenant_id": str(event.tenant_id),
        "evidence_id": str(event.evidence_id),
        "sequence": event.sequence,
        "event_type": event_type,
        "actor_user_id": str(event.actor_user_id) if event.actor_user_id else None,
        "occurred_at": _iso_utc(event.occurred_at),
        "details": event.details or {},
        "prev_hash": event.prev_hash,
        "event_hash": event.event_hash,
    }


def _evidence_document(record: EvidenceRecord) -> dict[str, Any]:
    status = record.status.value if hasattr(record.status, "value") else str(record.status)
    return {
        "id": str(record.id),
        "title": record.title,
        "content_type": record.content_type,
        "size_bytes": record.size_bytes,
        "sha256_digest": record.sha256_digest,
        "storage_key_version": record.storage_key_version,
        "original_preserved": record.original_preserved,
        "status": status,
        "handling_classification": record.handling_classification,
        "case_reference": record.case_reference,
        "metadata": record.metadata_json or {},
        "created_at": _iso_utc(record.created_at),
    }


def _build_zip(manifest: dict[str, Any], original: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(
            MANIFEST_NAME,
            json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
        )
        archive.writestr(ORIGINAL_NAME, original)
    return buffer.getvalue()


def export_evidence(
    db: Session,
    settings: Settings,
    store: EvidenceObjectStore,
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor: User,
    password: str,
    mfa_code: str,
    reason: str | None = None,
    meta: RequestMeta | None = None,
) -> EvidenceExport:
    """Export one evidence original as a verifiable package.

    The caller must confirm the export with the account password and a fresh
    second factor (TOTP or unused recovery code). The original is decrypted
    and re-verified in memory. An ``EXPORTED`` custody event and an
    ``evidence.exported`` audit event are recorded in the same transaction.
    """

    set_tenant_context(db, tenant_id)
    record = get_evidence(db, tenant_id, evidence_id)
    now = utcnow()
    try:
        method = confirm_reauthentication(
            db, settings, user=actor, password=password, code=mfa_code, now=now
        )
    except AppError as exc:
        append_audit_event(
            db,
            tenant_id=tenant_id,
            action="evidence.export_denied",
            resource_type="evidence",
            resource_id=evidence_id,
            outcome=AuditOutcome.FAILURE,
            actor_user_id=actor.id,
            details={"reason": exc.code},
            meta=meta or RequestMeta(),
        )
        db.commit()
        raise

    plaintext = load_verified_original(
        db, settings, store, tenant_id=tenant_id, record=record
    )
    cleaned_reason = (reason or "").strip() or None
    package_id = uuid.uuid4()
    exported_at = utcnow()
    custody = append_custody_event(
        db,
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        event_type=CustodyEventType.EXPORTED,
        actor_user_id=actor.id,
        occurred_at=exported_at,
        details={
            "package_id": str(package_id),
            "sha256": record.sha256_digest,
            "size_bytes": record.size_bytes,
            "reason": cleaned_reason,
            "confirmation_method": method,
        },
    )

    events = list(
        db.scalars(
            select(EvidenceCustodyEvent)
            .where(
                EvidenceCustodyEvent.tenant_id == tenant_id,
                EvidenceCustodyEvent.evidence_id == evidence_id,
            )
            .order_by(EvidenceCustodyEvent.sequence.asc())
        )
    )
    manifest: dict[str, Any] = {
        "version": EXPORT_VERSION,
        "package_id": str(package_id),
        "exported_at": _iso_utc(exported_at),
        "exported_by_user_id": str(actor.id),
        "tenant_id": str(tenant_id),
        "reason": cleaned_reason,
        "confirmation_method": method,
        "signing_key_id": EXPORT_SIGNING_KEY_ID,
        "evidence": _evidence_document(record),
        "original": {
            "path": ORIGINAL_NAME,
            "sha256": record.sha256_digest,
            "size_bytes": record.size_bytes,
        },
        "custody_head": {"sequence": custody.sequence, "hash": custody.event_hash},
        "custody_events": [_custody_event_document(event) for event in events],
    }
    manifest["package_hash"] = compute_export_package_hash(manifest)
    manifest["signature"] = compute_export_signature(settings, manifest["package_hash"])
    package_bytes = _build_zip(manifest, plaintext)

    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="evidence.exported",
        resource_type="evidence",
        resource_id=evidence_id,
        actor_user_id=actor.id,
        details={
            "package_id": str(package_id),
            "sha256": record.sha256_digest,
            "size_bytes": record.size_bytes,
            "package_hash": manifest["package_hash"],
            "signing_key_id": EXPORT_SIGNING_KEY_ID,
            "confirmation_method": method,
            "reason": cleaned_reason,
            "custody_event_id": str(custody.id),
            "custody_sequence": custody.sequence,
        },
        meta=meta or RequestMeta(),
    )
    return EvidenceExport(
        package_bytes=package_bytes,
        file_name=f"dharma-export-{evidence_id}.zip",
        package_id=package_id,
        package_hash=manifest["package_hash"],
        sha256_digest=record.sha256_digest,
        custody_event_id=custody.id,
    )
