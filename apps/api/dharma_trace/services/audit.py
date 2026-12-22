from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import set_tenant_context, utcnow
from ..models import AuditEvent, AuditHead, AuditOutcome

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class RequestMeta:
    ip_address: str | None = None
    user_agent: str | None = None
    request_id: str | None = None


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def compute_event_hash(
    *,
    tenant_id: uuid.UUID,
    sequence: int,
    occurred_at: datetime,
    actor_user_id: uuid.UUID | None,
    actor_type: str,
    action: str,
    resource_type: str,
    resource_id: str | None,
    outcome: AuditOutcome,
    ip_address: str | None,
    user_agent: str | None,
    request_id: str | None,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    payload = {
        "tenant_id": str(tenant_id),
        "sequence": sequence,
        "occurred_at": _iso_utc(occurred_at),
        "actor_user_id": str(actor_user_id) if actor_user_id else None,
        "actor_type": actor_type,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome.value if isinstance(outcome, AuditOutcome) else str(outcome),
        "ip_address": ip_address,
        "user_agent": user_agent,
        "request_id": request_id,
        "details": details or {},
        "prev_hash": prev_hash,
    }
    return hashlib.sha256((prev_hash + "\n" + _canonical(payload)).encode("utf-8")).hexdigest()


def append_audit_event(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    action: str,
    resource_type: str,
    resource_id: str | uuid.UUID | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    actor_user_id: uuid.UUID | None = None,
    actor_type: str | None = None,
    details: dict[str, Any] | None = None,
    meta: RequestMeta | None = None,
) -> AuditEvent:
    """Append a tenant-scoped event and advance the tenant's hash-chain head.

    Callers must keep this in the same transaction as the audited change.
    The head row is locked on PostgreSQL to serialise sequence allocation.
    """

    meta = meta or RequestMeta()
    set_tenant_context(db, tenant_id)
    head = db.get(AuditHead, tenant_id, with_for_update=True)
    if head is None:
        head = AuditHead(tenant_id=tenant_id, last_sequence=0, last_hash=GENESIS_HASH)
        db.add(head)
        db.flush()

    sequence = head.last_sequence + 1
    occurred_at = utcnow()
    resolved_actor_type = actor_type or ("user" if actor_user_id else "anonymous")
    resource_value = str(resource_id) if resource_id is not None else None
    clean_details = details or {}
    # Round-trip through JSON so the stored value and hashed value are identical.
    clean_details = json.loads(_canonical(clean_details))
    event_hash = compute_event_hash(
        tenant_id=tenant_id,
        sequence=sequence,
        occurred_at=occurred_at,
        actor_user_id=actor_user_id,
        actor_type=resolved_actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_value,
        outcome=outcome,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
        request_id=meta.request_id,
        details=clean_details,
        prev_hash=head.last_hash,
    )
    event = AuditEvent(
        tenant_id=tenant_id,
        sequence=sequence,
        actor_user_id=actor_user_id,
        actor_type=resolved_actor_type,
        action=action,
        resource_type=resource_type,
        resource_id=resource_value,
        outcome=outcome,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
        request_id=meta.request_id,
        details=clean_details,
        occurred_at=occurred_at,
        prev_hash=head.last_hash,
        event_hash=event_hash,
    )
    db.add(event)
    head.last_sequence = sequence
    head.last_hash = event_hash
    head.updated_at = occurred_at
    db.flush()
    return event


def verify_audit_chain(db: Session, tenant_id: uuid.UUID) -> dict[str, Any]:
    """Recompute every event hash and compare the chain with its head."""

    set_tenant_context(db, tenant_id)
    head = db.get(AuditHead, tenant_id)
    events = list(
        db.scalars(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.sequence.asc())
        )
    )
    expected_sequence = 1
    previous_hash = GENESIS_HASH
    first_invalid: int | None = None
    computed_last: str | None = None

    for event in events:
        if event.sequence != expected_sequence or event.prev_hash != previous_hash:
            first_invalid = expected_sequence
            break
        recomputed = compute_event_hash(
            tenant_id=event.tenant_id,
            sequence=event.sequence,
            occurred_at=event.occurred_at,
            actor_user_id=event.actor_user_id,
            actor_type=event.actor_type,
            action=event.action,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            outcome=event.outcome,
            ip_address=event.ip_address,
            user_agent=event.user_agent,
            request_id=event.request_id,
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
