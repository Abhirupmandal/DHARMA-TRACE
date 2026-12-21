from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from ...models import AuditOutcome
from ...schemas import AuditListResponse, AuditVerifyResponse
from ...security.rbac import Permission
from ...services import members as member_service
from ...services.tenants import Principal
from ..deps import get_db, rate_limit, require_permission

router = APIRouter(prefix="/audit-events", tags=["audit"])


@router.get("", response_model=AuditListResponse)
def list_events(
    limit: int = Query(default=50, ge=1, le=200),
    before_sequence: int | None = Query(default=None, ge=1),
    action: str | None = Query(default=None, max_length=100),
    outcome: AuditOutcome | None = Query(default=None),
    principal: Principal = Depends(require_permission(Permission.AUDIT_READ)),
    db: Session = Depends(get_db),
) -> AuditListResponse:
    return member_service.list_audit_events(
        db,
        principal.tenant.id,
        limit=limit,
        before_sequence=before_sequence,
        action=action,
        outcome=outcome,
    )


@router.get(
    "/verify",
    response_model=AuditVerifyResponse,
    dependencies=[Depends(rate_limit("audit-verify-ip", 30, 300))],
)
def verify_chain(
    principal: Principal = Depends(require_permission(Permission.AUDIT_VERIFY)),
    db: Session = Depends(get_db),
) -> AuditVerifyResponse:
    return member_service.verify_tenant_audit(db, principal.tenant.id)
