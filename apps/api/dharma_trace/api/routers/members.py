from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from ...config import Settings
from ...schemas import (
    InvitationCreatedOut,
    InvitationCreateRequest,
    InvitationOut,
    MemberOut,
    MemberUpdateRequest,
)
from ...security.rbac import Permission
from ...services import members as member_service
from ...services.audit import RequestMeta
from ...services.tenants import Principal
from ..deps import get_app_settings, get_db, get_meta, rate_limit, require_permission

router = APIRouter(prefix="/members", tags=["members"])


@router.get("", response_model=list[MemberOut])
def list_members(
    principal: Principal = Depends(require_permission(Permission.MEMBER_READ)),
    db: Session = Depends(get_db),
) -> list[MemberOut]:
    return member_service.list_members(db, principal.tenant.id)


@router.post(
    "/invitations",
    response_model=InvitationCreatedOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("invite-ip", 60, 3600))],
)
def invite_member(
    payload: InvitationCreateRequest,
    principal: Principal = Depends(require_permission(Permission.MEMBER_INVITE)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> InvitationCreatedOut:
    invitation, raw_token = member_service.invite_member(
        db,
        settings,
        principal,
        email=str(payload.email),
        role=payload.role,
        meta=meta,
    )
    db.commit()
    base = InvitationOut.model_validate(invitation).model_dump()
    return InvitationCreatedOut(**base, invite_token=raw_token)


@router.patch("/{user_id}", response_model=MemberOut)
def update_member(
    user_id: uuid.UUID,
    payload: MemberUpdateRequest,
    principal: Principal = Depends(require_permission(Permission.MEMBER_UPDATE)),
    db: Session = Depends(get_db),
    meta: RequestMeta = Depends(get_meta),
) -> MemberOut:
    member = member_service.update_member(
        db, principal, target_user_id=user_id, changes=payload, meta=meta
    )
    db.commit()
    return member

