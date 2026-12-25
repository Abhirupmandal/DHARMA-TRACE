from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import (
    AuditEvent,
    AuditHead,
    EvidenceCustodyEvent,
    EvidenceCustodyHead,
    EvidenceRecord,
)
from ..schemas import CheckpointDocumentOut, CheckpointIssueOut, CheckpointVerifyResponse
from ..storage.checkpoint_store import CheckpointStore, CheckpointStoreError
from .audit import GENESIS_HASH, RequestMeta, append_audit_event, verify_audit_chain
from .custody import verify_custody_chain

CHECKPOINT_VERSION = 1
SIGNING_KEY_ID = "checkpoint-hmac-sha256-v1"
_SIGNING_KEY_CONTEXT = b"dharma-trace:checkpoint-signing-key:v1"
_MAX_WRITE_ATTEMPTS = 3


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def checkpoint_payload(document: dict[str, Any]) -> dict[str, Any]:
    """Return the signed part of a checkpoint document."""
    return {
        key: value
        for key, value in document.items()
        if key not in {"checkpoint_hash", "signature"}
    }


def compute_checkpoint_hash(document: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(checkpoint_payload(document)).encode("utf-8")).hexdigest()


def compute_checkpoint_signature(settings: Settings, checkpoint_hash: str) -> str:
    return hmac.new(
        settings.checkpoint_key_bytes,
        checkpoint_hash.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


def _audit_head_snapshot(db: Session, tenant_id: uuid.UUID) -> tuple[int, str]:
    head = db.get(AuditHead, tenant_id)
    if head is None:
        return 0, GENESIS_HASH
    return head.last_sequence, head.last_hash


def _custody_head_snapshot(db: Session, tenant_id: uuid.UUID) -> list[dict[str, Any]]:
    evidence_ids = list(
        db.scalars(
            select(EvidenceRecord.id)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.id.asc())
        )
    )
    heads = {
        head.evidence_id: head
        for head in db.scalars(
            select(EvidenceCustodyHead).where(EvidenceCustodyHead.tenant_id == tenant_id)
        )
    }
    snapshot: list[dict[str, Any]] = []
    for evidence_id in evidence_ids:
        head = heads.get(evidence_id)
        snapshot.append(
            {
                "evidence_id": str(evidence_id),
                "sequence": head.last_sequence if head else 0,
                "hash": head.last_hash if head else GENESIS_HASH,
            }
        )
    snapshot.sort(key=lambda item: item["evidence_id"])
    return snapshot


def _heads_digest(heads: list[dict[str, Any]]) -> str:
    return hashlib.sha256(_canonical(heads).encode("utf-8")).hexdigest()


def create_checkpoint(
    db: Session,
    settings: Settings,
    store: CheckpointStore,
    *,
    tenant_id: uuid.UUID,
    actor_user_id: uuid.UUID | None = None,
    meta: RequestMeta | None = None,
) -> CheckpointDocumentOut:
    """Write one signed checkpoint of the tenant's audit and custody heads.

    The checkpoint is written to the checkpoint store before the audit event
    that records its creation is appended. The checkpoint therefore anchors
    the audit chain just before ``integrity.checkpoint_created``.
    """

    set_tenant_context(db, tenant_id)
    audit_sequence, audit_hash = _audit_head_snapshot(db, tenant_id)
    heads = _custody_head_snapshot(db, tenant_id)
    digest = _heads_digest(heads)

    document: dict[str, Any] | None = None
    for attempt in range(_MAX_WRITE_ATTEMPTS):
        try:
            existing = store.list_raw(tenant_id)
        except CheckpointStoreError as exc:
            raise AppError(
                500, "checkpoint.store_unreadable", "A stored checkpoint could not be read"
            ) from exc
        last = existing[-1][1] if existing else None
        sequence = len(existing) + 1
        checkpoint_id = uuid.uuid4()
        candidate: dict[str, Any] = {
            "version": CHECKPOINT_VERSION,
            "sequence": sequence,
            "checkpoint_id": str(checkpoint_id),
            "tenant_id": str(tenant_id),
            "created_at": _iso_utc(utcnow()),
            "previous_checkpoint_hash": (
                last.get("checkpoint_hash") if isinstance(last, dict) else None
            ),
            "audit": {"sequence": audit_sequence, "hash": audit_hash},
            "custody_evidence_count": len(heads),
            "custody_heads_digest": digest,
            "custody_heads": heads,
            "signing_key_id": SIGNING_KEY_ID,
        }
        candidate["checkpoint_hash"] = compute_checkpoint_hash(candidate)
        candidate["signature"] = compute_checkpoint_signature(
            settings, candidate["checkpoint_hash"]
        )
        try:
            store.put(
                tenant_id=tenant_id,
                sequence=sequence,
                checkpoint_id=checkpoint_id,
                document=candidate,
            )
        except FileExistsError as exc:
            if attempt == _MAX_WRITE_ATTEMPTS - 1:
                raise AppError(
                    409,
                    "checkpoint.conflict",
                    "Another checkpoint was written at the same time. Try again.",
                ) from exc
            continue
        document = candidate
        break

    assert document is not None
    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="integrity.checkpoint_created",
        resource_type="checkpoint",
        resource_id=document["checkpoint_id"],
        actor_user_id=actor_user_id,
        details={
            "sequence": document["sequence"],
            "checkpoint_hash": document["checkpoint_hash"],
            "audit_head_sequence": audit_sequence,
            "audit_head_hash": audit_hash,
            "custody_evidence_count": len(heads),
            "custody_heads_digest": digest,
        },
        meta=meta or RequestMeta(),
    )
    return CheckpointDocumentOut.model_validate(document)


def list_checkpoints(store: CheckpointStore, tenant_id: uuid.UUID) -> list[CheckpointDocumentOut]:
    try:
        raw = store.list_raw(tenant_id)
    except CheckpointStoreError as exc:
        raise AppError(
            500, "checkpoint.store_unreadable", "A stored checkpoint could not be read"
        ) from exc
    return [CheckpointDocumentOut.model_validate(document) for _, document in raw]


def _issue(
    code: str,
    *,
    checkpoint_sequence: int | None = None,
    evidence_id: uuid.UUID | None = None,
    detail: str,
) -> CheckpointIssueOut:
    return CheckpointIssueOut(
        code=code,
        checkpoint_sequence=checkpoint_sequence,
        evidence_id=evidence_id,
        detail=detail,
    )


def _verify_checkpoint_files(
    settings: Settings,
    tenant_id: uuid.UUID,
    raw_items: list[tuple[str, dict[str, Any]]],
    issues: list[CheckpointIssueOut],
) -> list[CheckpointDocumentOut]:
    """Check file order, chain links, document hashes and signatures."""

    valid_docs: list[CheckpointDocumentOut] = []
    expected_previous_hash: str | None = None
    for index, (name, raw) in enumerate(raw_items, start=1):
        try:
            doc = CheckpointDocumentOut.model_validate(raw)
        except ValidationError:
            issues.append(
                _issue(
                    "checkpoint_invalid",
                    checkpoint_sequence=index,
                    detail=f"Checkpoint file {name} does not match the expected format",
                )
            )
            expected_previous_hash = None
            continue

        if doc.tenant_id != tenant_id:
            issues.append(
                _issue(
                    "tenant_mismatch",
                    checkpoint_sequence=index,
                    detail="Checkpoint belongs to a different workspace",
                )
            )
        if doc.sequence != index:
            issues.append(
                _issue(
                    "sequence_invalid",
                    checkpoint_sequence=index,
                    detail=f"Checkpoint sequence {doc.sequence} is out of order",
                )
            )
        if expected_previous_hash is not None and not hmac.compare_digest(
            doc.previous_checkpoint_hash or "", expected_previous_hash
        ):
            issues.append(
                _issue(
                    "chain_broken",
                    checkpoint_sequence=doc.sequence,
                    detail="Checkpoint does not link to the previous checkpoint hash",
                )
            )
        recomputed_hash = compute_checkpoint_hash(raw)
        if not hmac.compare_digest(doc.checkpoint_hash, recomputed_hash):
            issues.append(
                _issue(
                    "hash_mismatch",
                    checkpoint_sequence=doc.sequence,
                    detail="Stored checkpoint hash does not match the document",
                )
            )
        expected_signature = compute_checkpoint_signature(settings, doc.checkpoint_hash)
        if not hmac.compare_digest(doc.signature, expected_signature):
            issues.append(
                _issue(
                    "signature_invalid",
                    checkpoint_sequence=doc.sequence,
                    detail="Checkpoint signature does not match the signing key",
                )
            )
        if doc.custody_evidence_count != len(doc.custody_heads):
            issues.append(
                _issue(
                    "custody_count_mismatch",
                    checkpoint_sequence=doc.sequence,
                    detail="Custody evidence count does not match the listed heads",
                )
            )
        if not hmac.compare_digest(doc.custody_heads_digest, _heads_digest(
            [head.model_dump(mode="json") for head in doc.custody_heads]
        )):
            issues.append(
                _issue(
                    "custody_digest_mismatch",
                    checkpoint_sequence=doc.sequence,
                    detail="Custody heads digest does not match the listed heads",
                )
            )
        valid_docs.append(doc)
        expected_previous_hash = doc.checkpoint_hash
    return valid_docs


def _check_monotonic(
    docs: list[CheckpointDocumentOut], issues: list[CheckpointIssueOut]
) -> None:
    """Check that later checkpoints never move a chain head backwards."""

    previous_audit_sequence = -1
    previous_audit_hash = GENESIS_HASH
    previous_custody: dict[uuid.UUID, tuple[int, str]] = {}
    for doc in docs:
        if doc.audit.sequence < previous_audit_sequence:
            issues.append(
                _issue(
                    "audit_rollback",
                    checkpoint_sequence=doc.sequence,
                    detail="Audit head sequence is lower than in an earlier checkpoint",
                )
            )
        elif doc.audit.sequence == previous_audit_sequence and not hmac.compare_digest(
            doc.audit.hash, previous_audit_hash
        ):
            issues.append(
                _issue(
                    "audit_head_mismatch",
                    checkpoint_sequence=doc.sequence,
                    detail="Audit head hash differs from an earlier checkpoint at the same sequence",
                )
            )
        previous_audit_sequence = doc.audit.sequence
        previous_audit_hash = doc.audit.hash

        current_ids = {head.evidence_id for head in doc.custody_heads}
        for evidence_id in previous_custody:
            if evidence_id not in current_ids:
                issues.append(
                    _issue(
                        "custody_head_missing",
                        checkpoint_sequence=doc.sequence,
                        evidence_id=evidence_id,
                        detail="Evidence head present in an earlier checkpoint is missing",
                    )
                )
        for head in doc.custody_heads:
            earlier = previous_custody.get(head.evidence_id)
            if earlier is not None:
                earlier_sequence, earlier_hash = earlier
                if head.sequence < earlier_sequence:
                    issues.append(
                        _issue(
                            "custody_rollback",
                            checkpoint_sequence=doc.sequence,
                            evidence_id=head.evidence_id,
                            detail="Custody head sequence is lower than in an earlier checkpoint",
                        )
                    )
                elif head.sequence == earlier_sequence and not hmac.compare_digest(
                    head.hash, earlier_hash
                ):
                    issues.append(
                        _issue(
                            "custody_head_mismatch",
                            checkpoint_sequence=doc.sequence,
                            evidence_id=head.evidence_id,
                            detail=(
                                "Custody head hash differs from an earlier checkpoint "
                                "at the same sequence"
                            ),
                        )
                    )
            previous_custody[head.evidence_id] = (head.sequence, head.hash)


def _reconcile_audit(
    db: Session,
    tenant_id: uuid.UUID,
    latest: CheckpointDocumentOut,
    issues: list[CheckpointIssueOut],
) -> None:
    chain = verify_audit_chain(db, tenant_id)
    if not chain["valid"]:
        issues.append(
            _issue(
                "audit_chain_invalid",
                checkpoint_sequence=latest.sequence,
                detail="The current audit chain does not verify",
            )
        )
        return
    head = db.get(AuditHead, tenant_id)
    current_sequence = head.last_sequence if head else 0
    anchor_sequence = latest.audit.sequence
    if anchor_sequence > current_sequence:
        issues.append(
            _issue(
                "audit_rollback",
                checkpoint_sequence=latest.sequence,
                detail="Audit head is behind the latest checkpoint",
            )
        )
        return
    if anchor_sequence == 0:
        if latest.audit.hash != GENESIS_HASH:
            issues.append(
                _issue(
                    "audit_head_mismatch",
                    checkpoint_sequence=latest.sequence,
                    detail="Checkpoint audit genesis hash is not the empty-chain hash",
                )
            )
        return
    event_hash = db.scalar(
        select(AuditEvent.event_hash).where(
            AuditEvent.tenant_id == tenant_id,
            AuditEvent.sequence == anchor_sequence,
        )
    )
    if event_hash is None or not hmac.compare_digest(event_hash, latest.audit.hash):
        issues.append(
            _issue(
                "audit_history_rewritten",
                checkpoint_sequence=latest.sequence,
                detail="Audit chain no longer matches the anchored checkpoint head",
            )
        )


def _reconcile_custody(
    db: Session,
    tenant_id: uuid.UUID,
    latest: CheckpointDocumentOut,
    issues: list[CheckpointIssueOut],
) -> None:
    evidence_ids = set(
        db.scalars(select(EvidenceRecord.id).where(EvidenceRecord.tenant_id == tenant_id))
    )
    heads = {
        head.evidence_id: head
        for head in db.scalars(
            select(EvidenceCustodyHead).where(EvidenceCustodyHead.tenant_id == tenant_id)
        )
    }
    for anchor in latest.custody_heads:
        if anchor.evidence_id not in evidence_ids:
            issues.append(
                _issue(
                    "evidence_missing",
                    checkpoint_sequence=latest.sequence,
                    evidence_id=anchor.evidence_id,
                    detail="Evidence record from the latest checkpoint no longer exists",
                )
            )
            continue
        head = heads.get(anchor.evidence_id)
        current_sequence = head.last_sequence if head else 0
        current_hash = head.last_hash if head else GENESIS_HASH
        if anchor.sequence > current_sequence:
            issues.append(
                _issue(
                    "custody_rollback",
                    checkpoint_sequence=latest.sequence,
                    evidence_id=anchor.evidence_id,
                    detail="Custody head is behind the latest checkpoint",
                )
            )
            continue
        if anchor.sequence == 0:
            if anchor.hash != GENESIS_HASH:
                issues.append(
                    _issue(
                        "custody_head_mismatch",
                        checkpoint_sequence=latest.sequence,
                        evidence_id=anchor.evidence_id,
                        detail="Checkpoint custody genesis hash is not the empty-chain hash",
                    )
                )
        elif anchor.sequence == current_sequence:
            if not hmac.compare_digest(current_hash, anchor.hash):
                issues.append(
                    _issue(
                        "custody_head_mismatch",
                        checkpoint_sequence=latest.sequence,
                        evidence_id=anchor.evidence_id,
                        detail="Custody head no longer matches the anchored checkpoint head",
                    )
                )
        else:
            event_hash = db.scalar(
                select(EvidenceCustodyEvent.event_hash).where(
                    EvidenceCustodyEvent.tenant_id == tenant_id,
                    EvidenceCustodyEvent.evidence_id == anchor.evidence_id,
                    EvidenceCustodyEvent.sequence == anchor.sequence,
                )
            )
            if event_hash is None or not hmac.compare_digest(event_hash, anchor.hash):
                issues.append(
                    _issue(
                        "custody_history_rewritten",
                        checkpoint_sequence=latest.sequence,
                        evidence_id=anchor.evidence_id,
                        detail="Custody chain no longer matches the anchored checkpoint head",
                    )
                )
        chain = verify_custody_chain(db, tenant_id, anchor.evidence_id)
        if not chain["valid"]:
            issues.append(
                _issue(
                    "custody_chain_invalid",
                    checkpoint_sequence=latest.sequence,
                    evidence_id=anchor.evidence_id,
                    detail="The current custody chain does not verify",
                )
            )


def verify_checkpoints(
    db: Session, settings: Settings, store: CheckpointStore, *, tenant_id: uuid.UUID
) -> CheckpointVerifyResponse:
    """Verify signed checkpoints and reconcile the latest one with the database.

    Checks that each file is well formed, ordered, hash-linked and signed with
    the checkpoint key, and that no checkpoint moves an audit or custody head
    backwards. The latest checkpoint is then compared with the live database
    state: audit chain, evidence records and custody heads must still contain
    the anchored hashes.
    """

    set_tenant_context(db, tenant_id)
    issues: list[CheckpointIssueOut] = []
    try:
        raw_items = store.list_raw(tenant_id)
    except CheckpointStoreError:
        issues.append(
            _issue(
                "checkpoint_unreadable",
                detail="A stored checkpoint file could not be read",
            )
        )
        return CheckpointVerifyResponse(
            valid=False,
            checkpoint_count=0,
            latest_checkpoint_sequence=None,
            latest_checkpoint_hash=None,
            generated_at=utcnow(),
            issues=issues,
        )
    if not raw_items:
        issues.append(
            _issue("no_checkpoints", detail="This workspace has no signed checkpoints")
        )
        return CheckpointVerifyResponse(
            valid=False,
            checkpoint_count=0,
            latest_checkpoint_sequence=None,
            latest_checkpoint_hash=None,
            generated_at=utcnow(),
            issues=issues,
        )

    docs = _verify_checkpoint_files(settings, tenant_id, raw_items, issues)
    if docs:
        _check_monotonic(docs, issues)
        latest = docs[-1]
        _reconcile_audit(db, tenant_id, latest, issues)
        _reconcile_custody(db, tenant_id, latest, issues)
    return CheckpointVerifyResponse(
        valid=not issues,
        checkpoint_count=len(raw_items),
        latest_checkpoint_sequence=docs[-1].sequence if docs else None,
        latest_checkpoint_hash=docs[-1].checkpoint_hash if docs else None,
        generated_at=utcnow(),
        issues=issues,
    )
