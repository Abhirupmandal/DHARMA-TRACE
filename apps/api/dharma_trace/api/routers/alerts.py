from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ...schemas import IntegrityAlertListResponse, IntegrityAlertOut
from ...security.rbac import Permission
from ...services import alerts as alert_service
from ...services.tenants import Principal
from ..deps import get_db, require_permission

router = APIRouter(prefix="/integrity-alerts", tags=["integrity-alerts"])


@router.get("", response_model=IntegrityAlertListResponse)
def list_integrity_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    include_resolved: bool = Query(default=True),
    principal: Principal = Depends(require_permission(Permission.INTEGRITY_ALERT_READ)),
    db: Session = Depends(get_db),
) -> IntegrityAlertListResponse:
    rows, has_more = alert_service.list_integrity_alerts(
        db,
        principal.tenant.id,
        limit=limit,
        include_resolved=include_resolved,
    )
    return IntegrityAlertListResponse(
        items=[IntegrityAlertOut.model_validate(row) for row in rows],
        has_more=has_more,
    )
