from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from ...config import Settings
from ...schemas import OverviewResponse, TenantKeyOut, TenantOut
from ...security.rbac import Permission
from ...services import tenants as tenant_service
from ...services.audit import RequestMeta
from ...services.tenants import (
    Principal,
    build_overview,
    key_out,
    list_tenant_keys,
    tenant_out,
)
from ..deps import get_app_settings, get_db, get_meta, require_permission

router = APIRouter(prefix="/tenants", tags=["tenants"])


@router.get("/current", response_model=TenantOut)
def current_tenant(principal: Principal = Depends(require_permission(Permission.TENANT_READ))) -> TenantOut:
    return tenant_out(principal.tenant)


@router.get("/current/overview", response_model=OverviewResponse)
def overview(
    principal: Principal = Depends(require_permission(Permission.TENANT_READ)),
    db: Session = Depends(get_db),
) -> OverviewResponse:
    return build_overview(db, principal)


@router.get("/current/keys", response_model=list[TenantKeyOut])
def keys(
    principal: Principal = Depends(require_permission(Permission.TENANT_READ)),
    db: Session = Depends(get_db),
) -> list[TenantKeyOut]:
    return [key_out(key) for key in list_tenant_keys(db, principal.tenant.id)]


@router.post(
    "/current/keys/rotate",
    response_model=TenantKeyOut,
    status_code=status.HTTP_201_CREATED,
)
def rotate_key(
    principal: Principal = Depends(require_permission(Permission.KEY_ROTATE)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> TenantKeyOut:
    key = tenant_service.rotate_tenant_key(db, settings, principal=principal, meta=meta)
    db.commit()
    return key_out(key)
