from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import (
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceCustodyHead,
    EvidenceRecord,
)

GENESIS_HASH = "0" * 64


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def compute_custody_event_hash(
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
    sequence: int,
    occurred_at: datetime,
    event_type: CustodyEventType | str,
    actor_user_id: uuid.UUID | None,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    event_value = event_type.value if isinstance(event_type, CustodyEventType) else str(event_type)
    payload = {
        "tenant_id": str(tenant_id),
        "evidence_id": str(evidence_id),
        "sequence": sequence,
        "occurred_at": _iso_utc(occurred_at),
        "event_type": event_value,
        "actor_user_id": str(actor_user_id) if actor_user_id else None,
        "details": details or {},
        "prev_hash": prev_hash,
    }
    return hashlib.sha256((prev_hash + "\n" + _canonical(payload)).encode("utf-8")).hexdigest()


def _require_evidence(
    db: Session, tenant_id: uuid.UUID, evidence_id: uuid.UUID, *, for_update: bool = False
) -> EvidenceRecord:
    set_tenant_context(db, tenant_id)
    record = db.get(EvidenceRecord, evidence_id, with_for_update=for_update)
    if record is None or record.tenant_id != tenant_id:
        raise AppError(404, "evidence.not_found", "Evidence record not found")
    return record


def _events_for(
    db: Session, tenant_id: uuid.UUID, evidence_id: uuid.UUID
) -> list[EvidenceCustodyEvent]:
    return list(
        db.scalars(
            select(EvidenceCustodyEvent)
            .where(
                EvidenceCustodyEvent.tenant_id == tenant_id,
                EvidenceCustodyEvent.evidence_id == evidence_id,
            )
            .order_by(EvidenceCustodyEvent.sequence.asc())
        )
    )


def append_custody_event(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
    event_type: CustodyEventType,
    actor_user_id: uuid.UUID | None = None,
    occurred_at: datetime | None = None,
    details: dict[str, Any] | None = None,
) -> EvidenceCustodyEvent:
    """Append one event and advance the evidence record's custody hash chain.

    The evidence row and custody head are locked on PostgreSQL so concurrent
    appends for the same evidence record allocate sequences serially. Callers
    must keep this in the same transaction as the custody change.
    """

    _require_evidence(db, tenant_id, evidence_id, for_update=True)

    head = db.get(EvidenceCustodyHead, evidence_id, with_for_update=True)
    if head is None:
        head = EvidenceCustodyHead(
            evidence_id=evidence_id,
            tenant_id=tenant_id,
            last_sequence=0,
            last_hash=GENESIS_HASH,
            updated_at=utcnow(),
        )
        db.add(head)
        db.flush()

    event_time = occurred_at or utcnow()
    sequence = head.last_sequence + 1
    previous_hash = head.last_hash
    clean_details = json.loads(_canonical(details or {}))
    event_hash = compute_custody_event_hash(
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        sequence=sequence,
        occurred_at=event_time,
        event_type=event_type,
        actor_user_id=actor_user_id,
        details=clean_details,
        prev_hash=previous_hash,
    )
    event = EvidenceCustodyEvent(
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        sequence=sequence,
        event_type=event_type,
        actor_user_id=actor_user_id,
        occurred_at=event_time,
        details=clean_details,
        prev_hash=previous_hash,
        event_hash=event_hash,
    )
    db.add(event)
    head.last_sequence = sequence
    head.last_hash = event_hash
    head.updated_at = event_time
    db.flush()
    return event


def list_custody_events(
    db: Session, tenant_id: uuid.UUID, evidence_id: uuid.UUID
) -> list[EvidenceCustodyEvent]:
    """Return the custody chain for one evidence record in sequence order."""

    _require_evidence(db, tenant_id, evidence_id)
    return _events_for(db, tenant_id, evidence_id)


def verify_custody_chain(
    db: Session, tenant_id: uuid.UUID, evidence_id: uuid.UUID
) -> dict[str, Any]:
    """Recompute every custody event hash and compare the chain with its head."""

    _require_evidence(db, tenant_id, evidence_id)
    head = db.get(EvidenceCustodyHead, evidence_id)
    events = _events_for(db, tenant_id, evidence_id)
    expected_sequence = 1
    previous_hash = GENESIS_HASH
    first_invalid: int | None = None
    computed_last: str | None = None

    for event in events:
        if event.sequence != expected_sequence or event.prev_hash != previous_hash:
            first_invalid = expected_sequence
            break
        recomputed = compute_custody_event_hash(
            tenant_id=event.tenant_id,
            evidence_id=event.evidence_id,
            sequence=event.sequence,
            occurred_at=event.occurred_at,
            event_type=event.event_type,
            actor_user_id=event.actor_user_id,
            details=event.details,
            prev_hash=event.prev_hash,
        )
        if recomputed != event.event_hash:
            first_invalid = event.sequence
            break
        previous_hash = event.event_hash
        computed_last = event.event_hash
        expected_sequence += 1

    checked = len(events) if first_invalid is None else first_invalid - 1
    head_sequence = head.last_sequence if head else 0
    stored_head_hash = head.last_hash if head else GENESIS_HASH
    head_matches = head_sequence == len(events) and stored_head_hash == previous_hash
    if first_invalid is None and not head_matches:
        first_invalid = len(events) + 1

    return {
        "valid": first_invalid is None and head_matches,
        "checked_events": checked,
        "first_invalid_sequence": first_invalid,
        "head_sequence": head_sequence,
        "computed_last_hash": computed_last,
    }
