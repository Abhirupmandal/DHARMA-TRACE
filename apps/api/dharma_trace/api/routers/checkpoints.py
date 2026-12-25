from __future__ import annotations

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from ...config import Settings
from ...schemas import (
    CheckpointDocumentOut,
    CheckpointListResponse,
    CheckpointVerifyResponse,
)
from ...security.rbac import Permission
from ...services import checkpoints as checkpoint_service
from ...services.audit import RequestMeta
from ...services.tenants import Principal
from ...storage.checkpoint_store import CheckpointStore
from ..deps import get_app_settings, get_db, get_meta, rate_limit, require_permission

router = APIRouter(prefix="/checkpoints", tags=["checkpoints"])


def get_checkpoint_store(request: Request) -> CheckpointStore:
    return request.app.state.checkpoint_store


@router.post(
    "",
    response_model=CheckpointDocumentOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("checkpoint-create-ip", 60, 300))],
)
def create_checkpoint(
    principal: Principal = Depends(require_permission(Permission.AUDIT_VERIFY)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
    store: CheckpointStore = Depends(get_checkpoint_store),
) -> CheckpointDocumentOut:
    document = checkpoint_service.create_checkpoint(
        db,
        settings,
        store,
        tenant_id=principal.tenant.id,
        actor_user_id=principal.user.id,
        meta=meta,
    )
    db.commit()
    return document


@router.get("", response_model=CheckpointListResponse)
def list_checkpoints(
    principal: Principal = Depends(require_permission(Permission.AUDIT_READ)),
    store: CheckpointStore = Depends(get_checkpoint_store),
) -> CheckpointListResponse:
    items = checkpoint_service.list_checkpoints(store, principal.tenant.id)
    return CheckpointListResponse(items=items)


@router.get(
    "/verify",
    response_model=CheckpointVerifyResponse,
    dependencies=[Depends(rate_limit("checkpoint-verify-ip", 30, 300))],
)
def verify_checkpoints(
    principal: Principal = Depends(require_permission(Permission.AUDIT_VERIFY)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    store: CheckpointStore = Depends(get_checkpoint_store),
) -> CheckpointVerifyResponse:
    return checkpoint_service.verify_checkpoints(
        db, settings, store, tenant_id=principal.tenant.id
    )
