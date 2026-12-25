from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from ...config import Settings
from ...models import CaseStatus
from ...schemas import (
    CaseCreateRequest,
    CaseEvidenceLinkOut,
    CaseEvidenceLinkRequest,
    CaseEvidenceListResponse,
    CaseIntegrityReportOut,
    CaseListResponse,
    CaseOut,
    CaseTimelineResponse,
    CaseUpdateRequest,
)
from ...security.rbac import Permission
from ...services import case_integrity as case_integrity_service
from ...services import cases as case_service
from ...services import evidence as evidence_service
from ...services.audit import RequestMeta
from ...services.tenants import Principal
from ...storage.evidence_store import EvidenceObjectStore
from ..deps import (
    get_app_settings,
    get_db,
    get_meta,
    rate_limit,
    require_permission,
)
from .evidence import get_evidence_store

router = APIRouter(prefix="/cases", tags=["cases"])


def _case_out(case, evidence_count: int) -> CaseOut:
    return CaseOut.model_validate(case).model_copy(update={"evidence_count": evidence_count})


def _link_out(link, record) -> CaseEvidenceLinkOut:
    return CaseEvidenceLinkOut(
        id=link.id,
        case_id=link.case_id,
        evidence_id=link.evidence_id,
        linked_by_user_id=link.linked_by_user_id,
        linked_at=link.linked_at,
        note=link.note,
        evidence=evidence_service.record_to_out(record),
    )


@router.post("", response_model=CaseOut, status_code=status.HTTP_201_CREATED)
def create_case(
    payload: CaseCreateRequest,
    principal: Principal = Depends(require_permission(Permission.CASE_MANAGE)),
    db: Session = Depends(get_db),
    meta: RequestMeta = Depends(get_meta),
) -> CaseOut:
    case = case_service.create_case(
        db,
        tenant_id=principal.tenant.id,
        actor_user_id=principal.user.id,
        case_number=payload.case_number,
        title=payload.title,
        description=payload.description,
        classification=payload.classification,
        meta=meta,
    )
    db.commit()
    return _case_out(case, 0)


@router.get("", response_model=CaseListResponse)
def list_cases(
    limit: int = Query(default=50, ge=1, le=200),
    status_filter: CaseStatus | None = Query(default=None, alias="status"),
    principal: Principal = Depends(require_permission(Permission.CASE_READ)),
    db: Session = Depends(get_db),
) -> CaseListResponse:
    items, has_more = case_service.list_cases(
        db, principal.tenant.id, limit=limit, status=status_filter
    )
    return CaseListResponse(
        items=[_case_out(case, count) for case, count in items],
        has_more=has_more,
    )


@router.get("/{case_id}", response_model=CaseOut)
def get_case(
    case_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.CASE_READ)),
    db: Session = Depends(get_db),
) -> CaseOut:
    case = case_service.get_case(db, principal.tenant.id, case_id)
    return _case_out(case, case_service.evidence_count(db, principal.tenant.id, case_id))


@router.patch("/{case_id}", response_model=CaseOut)
def update_case(
    case_id: uuid.UUID,
    payload: CaseUpdateRequest,
    principal: Principal = Depends(require_permission(Permission.CASE_MANAGE)),
    db: Session = Depends(get_db),
    meta: RequestMeta = Depends(get_meta),
) -> CaseOut:
    case = case_service.update_case(
        db,
        tenant_id=principal.tenant.id,
        case_id=case_id,
        actor_user_id=principal.user.id,
        changes=payload.model_dump(exclude_unset=True),
        meta=meta,
    )
    db.commit()
    return _case_out(case, case_service.evidence_count(db, principal.tenant.id, case_id))


@router.post(
    "/{case_id}/evidence",
    response_model=CaseEvidenceLinkOut,
    status_code=status.HTTP_201_CREATED,
)
def link_evidence(
    case_id: uuid.UUID,
    payload: CaseEvidenceLinkRequest,
    principal: Principal = Depends(require_permission(Permission.CASE_MANAGE)),
    db: Session = Depends(get_db),
    meta: RequestMeta = Depends(get_meta),
) -> CaseEvidenceLinkOut:
    link, record = case_service.link_evidence(
        db,
        tenant_id=principal.tenant.id,
        case_id=case_id,
        evidence_id=payload.evidence_id,
        actor_user_id=principal.user.id,
        note=payload.note,
        meta=meta,
    )
    db.commit()
    return _link_out(link, record)


@router.delete(
    "/{case_id}/evidence/{evidence_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
def unlink_evidence(
    case_id: uuid.UUID,
    evidence_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.CASE_MANAGE)),
    db: Session = Depends(get_db),
    meta: RequestMeta = Depends(get_meta),
) -> None:
    case_service.unlink_evidence(
        db,
        tenant_id=principal.tenant.id,
        case_id=case_id,
        evidence_id=evidence_id,
        actor_user_id=principal.user.id,
        meta=meta,
    )
    db.commit()


@router.get("/{case_id}/evidence", response_model=CaseEvidenceListResponse)
def list_case_evidence(
    case_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.CASE_READ)),
    db: Session = Depends(get_db),
) -> CaseEvidenceListResponse:
    rows = case_service.list_case_evidence(db, principal.tenant.id, case_id)
    return CaseEvidenceListResponse(items=[_link_out(link, record) for link, record in rows])


@router.post(
    "/{case_id}/integrity-check",
    response_model=CaseIntegrityReportOut,
    dependencies=[Depends(rate_limit("case-integrity-ip", 30, 300))],
)
def run_case_integrity_check(
    case_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
    store: EvidenceObjectStore = Depends(get_evidence_store),
) -> CaseIntegrityReportOut:
    report = case_integrity_service.run_case_integrity_check(
        db,
        settings,
        store,
        tenant_id=principal.tenant.id,
        case_id=case_id,
        actor_user_id=principal.user.id,
        meta=meta,
    )
    db.commit()
    return report


@router.get("/{case_id}/timeline", response_model=CaseTimelineResponse)
def get_case_timeline(
    case_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.CASE_READ)),
    db: Session = Depends(get_db),
) -> CaseTimelineResponse:
    return CaseTimelineResponse.model_validate(
        case_service.reconstruct_timeline(db, principal.tenant.id, case_id)
    )
