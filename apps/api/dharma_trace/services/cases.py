from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import (
    Case,
    CaseEvent,
    CaseEventType,
    CaseEvidenceLink,
    CaseStatus,
    EvidenceCustodyEvent,
    EvidenceRecord,
)
from ..services.audit import RequestMeta, append_audit_event


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def get_case(db: Session, tenant_id: uuid.UUID, case_id: uuid.UUID) -> Case:
    """Return one tenant-scoped case or raise 404."""
    set_tenant_context(db, tenant_id)
    case = db.get(Case, case_id)
    if case is None or case.tenant_id != tenant_id:
        raise AppError(404, "case.not_found", "Case not found")
    return case


def _evidence_counts(
    db: Session, tenant_id: uuid.UUID, case_ids: list[uuid.UUID]
) -> dict[uuid.UUID, int]:
    if not case_ids:
        return {}
    rows = db.execute(
        select(CaseEvidenceLink.case_id, func.count())
        .where(
            CaseEvidenceLink.tenant_id == tenant_id,
            CaseEvidenceLink.case_id.in_(case_ids),
        )
        .group_by(CaseEvidenceLink.case_id)
    ).all()
    return {case_id: count for case_id, count in rows}


def evidence_count(db: Session, tenant_id: uuid.UUID, case_id: uuid.UUID) -> int:
    set_tenant_context(db, tenant_id)
    return int(
        db.scalar(
            select(func.count())
            .select_from(CaseEvidenceLink)
            .where(
                CaseEvidenceLink.tenant_id == tenant_id,
                CaseEvidenceLink.case_id == case_id,
            )
        )
        or 0
    )


def append_case_event(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    event_type: CaseEventType,
    actor_user_id: uuid.UUID | None = None,
    evidence_id: uuid.UUID | None = None,
    occurred_at: datetime | None = None,
    details: dict[str, Any] | None = None,
) -> CaseEvent:
    """Append one case timeline event. Never stores evidence content."""
    set_tenant_context(db, tenant_id)
    event = CaseEvent(
        tenant_id=tenant_id,
        case_id=case_id,
        event_type=event_type,
        actor_user_id=actor_user_id,
        evidence_id=evidence_id,
        occurred_at=occurred_at or utcnow(),
        details=details or {},
    )
    db.add(event)
    db.flush()
    return event


def create_case(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    case_number: str,
    title: str,
    description: str | None = None,
    classification: str | None = None,
    meta: RequestMeta | None = None,
) -> Case:
    set_tenant_context(db, tenant_id)
    existing_id = db.scalar(
        select(Case.id).where(Case.tenant_id == tenant_id, Case.case_number == case_number)
    )
    if existing_id is not None:
        raise AppError(
            409,
            "case.number_taken",
            "A case with this case number already exists in this workspace",
            details={"case_id": str(existing_id)},
        )

    now = utcnow()
    case = Case(
        tenant_id=tenant_id,
        case_number=case_number,
        title=title,
        description=description,
        classification=classification,
        status=CaseStatus.OPEN,
        created_by_user_id=actor_user_id,
        created_at=now,
        updated_at=now,
    )
    try:
        db.add(case)
        db.flush()
        append_case_event(
            db,
            tenant_id=tenant_id,
            case_id=case.id,
            event_type=CaseEventType.CASE_CREATED,
            actor_user_id=actor_user_id,
            occurred_at=now,
            details={"case_number": case_number, "title": title},
        )
        append_audit_event(
            db,
            tenant_id=tenant_id,
            action="case.created",
            resource_type="case",
            resource_id=case.id,
            actor_user_id=actor_user_id,
            details={"case_id": str(case.id), "case_number": case_number, "title": title},
            meta=meta or RequestMeta(),
        )
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            409, "case.number_taken", "A case with this case number already exists in this workspace"
        ) from exc
    return case


def list_cases(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    limit: int = 50,
    status: CaseStatus | None = None,
) -> tuple[list[tuple[Case, int]], bool]:
    set_tenant_context(db, tenant_id)
    query = select(Case).where(Case.tenant_id == tenant_id)
    if status is not None:
        query = query.where(Case.status == status)
    rows = list(
        db.scalars(
            query.order_by(Case.created_at.desc(), Case.id.desc()).limit(limit + 1)
        )
    )
    page = rows[:limit]
    counts = _evidence_counts(db, tenant_id, [case.id for case in page])
    items = [(case, counts.get(case.id, 0)) for case in page]
    return items, len(rows) > limit


def update_case(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    changes: dict[str, Any],
    meta: RequestMeta | None = None,
) -> Case:
    """Apply explicitly supplied case fields and record the change."""
    case = get_case(db, tenant_id, case_id)
    now = utcnow()
    old_status = case.status
    changed: list[str] = []

    if "title" in changes and changes["title"] != case.title:
        case.title = changes["title"]
        changed.append("title")
    for field in ("description", "classification"):
        if field in changes and changes[field] != getattr(case, field):
            setattr(case, field, changes[field])
            changed.append(field)
    if "status" in changes and changes["status"] is not None and changes["status"] != case.status:
        case.status = changes["status"]
        changed.append("status")
        if case.status == CaseStatus.CLOSED:
            case.closed_at = now
        elif old_status == CaseStatus.CLOSED:
            case.closed_at = None

    if not changed:
        return case

    case.updated_at = now
    metadata_fields = [field for field in changed if field != "status"]
    if metadata_fields:
        append_case_event(
            db,
            tenant_id=tenant_id,
            case_id=case.id,
            event_type=CaseEventType.CASE_UPDATED,
            actor_user_id=actor_user_id,
            occurred_at=now,
            details={"changed_fields": metadata_fields},
        )
        append_audit_event(
            db,
            tenant_id=tenant_id,
            action="case.updated",
            resource_type="case",
            resource_id=case.id,
            actor_user_id=actor_user_id,
            details={
                "case_id": str(case.id),
                "case_number": case.case_number,
                "changed_fields": metadata_fields,
            },
            meta=meta or RequestMeta(),
        )
    if "status" in changed:
        append_case_event(
            db,
            tenant_id=tenant_id,
            case_id=case.id,
            event_type=CaseEventType.STATUS_CHANGED,
            actor_user_id=actor_user_id,
            occurred_at=now,
            details={
                "from_status": old_status.value,
                "to_status": case.status.value,
            },
        )
        append_audit_event(
            db,
            tenant_id=tenant_id,
            action="case.status_changed",
            resource_type="case",
            resource_id=case.id,
            actor_user_id=actor_user_id,
            details={
                "case_id": str(case.id),
                "case_number": case.case_number,
                "from_status": old_status.value,
                "to_status": case.status.value,
            },
            meta=meta or RequestMeta(),
        )
    return case


def link_evidence(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    note: str | None = None,
    meta: RequestMeta | None = None,
) -> tuple[CaseEvidenceLink, EvidenceRecord]:
    """Connect one tenant-scoped evidence record to a case."""
    case = get_case(db, tenant_id, case_id)
    record = db.get(EvidenceRecord, evidence_id)
    if record is None or record.tenant_id != tenant_id:
        raise AppError(404, "evidence.not_found", "Evidence record not found")

    existing = db.scalar(
        select(CaseEvidenceLink.id).where(
            CaseEvidenceLink.tenant_id == tenant_id,
            CaseEvidenceLink.case_id == case_id,
            CaseEvidenceLink.evidence_id == evidence_id,
        )
    )
    if existing is not None:
        raise AppError(
            409, "case.evidence_already_linked", "This evidence record is already linked to the case"
        )

    now = utcnow()
    link = CaseEvidenceLink(
        tenant_id=tenant_id,
        case_id=case_id,
        evidence_id=evidence_id,
        linked_by_user_id=actor_user_id,
        note=note,
        linked_at=now,
    )
    try:
        db.add(link)
        db.flush()
        append_case_event(
            db,
            tenant_id=tenant_id,
            case_id=case_id,
            event_type=CaseEventType.EVIDENCE_LINKED,
            actor_user_id=actor_user_id,
            evidence_id=evidence_id,
            occurred_at=now,
            details={
                "evidence_id": str(evidence_id),
                "evidence_title": record.title,
                "sha256_digest": record.sha256_digest,
                "note": note,
            },
        )
        append_audit_event(
            db,
            tenant_id=tenant_id,
            action="case.evidence_linked",
            resource_type="case",
            resource_id=case.id,
            actor_user_id=actor_user_id,
            details={
                "case_id": str(case.id),
                "case_number": case.case_number,
                "evidence_id": str(evidence_id),
                "sha256_digest": record.sha256_digest,
            },
            meta=meta or RequestMeta(),
        )
    except IntegrityError as exc:
        db.rollback()
        raise AppError(
            409, "case.evidence_already_linked", "This evidence record is already linked to the case"
        ) from exc
    return link, record


def unlink_evidence(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    case_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    meta: RequestMeta | None = None,
) -> None:
    case = get_case(db, tenant_id, case_id)
    link = db.scalar(
        select(CaseEvidenceLink).where(
            CaseEvidenceLink.tenant_id == tenant_id,
            CaseEvidenceLink.case_id == case_id,
            CaseEvidenceLink.evidence_id == evidence_id,
        )
    )
    if link is None:
        raise AppError(404, "case.evidence_link_not_found", "Evidence is not linked to this case")
    record = db.get(EvidenceRecord, evidence_id)
    db.delete(link)
    db.flush()
    append_case_event(
        db,
        tenant_id=tenant_id,
        case_id=case_id,
        event_type=CaseEventType.EVIDENCE_UNLINKED,
        actor_user_id=actor_user_id,
        evidence_id=evidence_id,
        occurred_at=utcnow(),
        details={
            "evidence_id": str(evidence_id),
            "evidence_title": record.title if record else None,
        },
    )
    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="case.evidence_unlinked",
        resource_type="case",
        resource_id=case.id,
        actor_user_id=actor_user_id,
        details={
            "case_id": str(case.id),
            "case_number": case.case_number,
            "evidence_id": str(evidence_id),
        },
        meta=meta or RequestMeta(),
    )


def list_case_evidence(
    db: Session, tenant_id: uuid.UUID, case_id: uuid.UUID
) -> list[tuple[CaseEvidenceLink, EvidenceRecord]]:
    get_case(db, tenant_id, case_id)
    rows = db.execute(
        select(CaseEvidenceLink, EvidenceRecord)
        .join(EvidenceRecord, EvidenceRecord.id == CaseEvidenceLink.evidence_id)
        .where(
            CaseEvidenceLink.tenant_id == tenant_id,
            CaseEvidenceLink.case_id == case_id,
            EvidenceRecord.tenant_id == tenant_id,
        )
        .order_by(CaseEvidenceLink.linked_at.asc(), CaseEvidenceLink.id.asc())
    ).all()
    return [(link, record) for link, record in rows]


def reconstruct_timeline(
    db: Session, tenant_id: uuid.UUID, case_id: uuid.UUID
) -> dict[str, Any]:
    """Rebuild a case timeline from case events and linked evidence custody events.

    The timeline is read-only and derived. It never returns evidence content.
    """
    links = list_case_evidence(db, tenant_id, case_id)
    evidence_by_id = {record.id: record for _, record in links}
    case_events = list(
        db.scalars(
            select(CaseEvent)
            .where(CaseEvent.tenant_id == tenant_id, CaseEvent.case_id == case_id)
            .order_by(CaseEvent.occurred_at.asc(), CaseEvent.id.asc())
        )
    )
    custody_events: list[EvidenceCustodyEvent] = []
    if evidence_by_id:
        custody_events = list(
            db.scalars(
                select(EvidenceCustodyEvent)
                .where(
                    EvidenceCustodyEvent.tenant_id == tenant_id,
                    EvidenceCustodyEvent.evidence_id.in_(list(evidence_by_id)),
                )
                .order_by(
                    EvidenceCustodyEvent.occurred_at.asc(),
                    EvidenceCustodyEvent.sequence.asc(),
                )
            )
        )

    case_event_order = {
        CaseEventType.CASE_CREATED: 0,
        CaseEventType.CASE_UPDATED: 1,
        CaseEventType.STATUS_CHANGED: 2,
        CaseEventType.EVIDENCE_LINKED: 3,
        CaseEventType.EVIDENCE_UNLINKED: 4,
    }
    sortable: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    for event in case_events:
        record = evidence_by_id.get(event.evidence_id) if event.evidence_id else None
        item = {
            "occurred_at": event.occurred_at,
            "source": "case",
            "event_type": event.event_type.value,
            "evidence_id": event.evidence_id,
            "evidence_title": record.title if record else None,
            "actor_user_id": event.actor_user_id,
            "sequence": None,
            "details": event.details or {},
            "prev_hash": None,
            "event_hash": None,
        }
        sortable.append(
            (
                (
                    _as_utc(event.occurred_at),
                    0,
                    case_event_order.get(event.event_type, 9),
                    str(event.id),
                ),
                item,
            )
        )
    for event in custody_events:
        record = evidence_by_id.get(event.evidence_id)
        item = {
            "occurred_at": event.occurred_at,
            "source": "custody",
            "event_type": event.event_type.value,
            "evidence_id": event.evidence_id,
            "evidence_title": record.title if record else None,
            "actor_user_id": event.actor_user_id,
            "sequence": event.sequence,
            "details": event.details or {},
            "prev_hash": event.prev_hash,
            "event_hash": event.event_hash,
        }
        sortable.append(
            ((_as_utc(event.occurred_at), 1, event.sequence, str(event.id)), item)
        )
    sortable.sort(key=lambda pair: pair[0])
    return {
        "case_id": case_id,
        "generated_at": utcnow(),
        "evidence_count": len(evidence_by_id),
        "case_event_count": len(case_events),
        "custody_event_count": len(custody_events),
        "items": [item for _, item in sortable],
    }
