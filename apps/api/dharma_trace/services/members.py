from __future__ import annotations

import uuid
from datetime import timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError, NotFoundError
from ..models import (
    AuditEvent,
    AuditOutcome,
    Invitation,
    Membership,
    MembershipStatus,
    Role,
    Tenant,
    TenantStatus,
    User,
    UserStatus,
)
from ..schemas import (
    AuditEventOut,
    AuditListResponse,
    AuditVerifyResponse,
    MemberOut,
    MemberUpdateRequest,
)
from ..security.passwords import hash_password, validate_password_strength, verify_password
from ..security.rbac import ASSIGNABLE_ROLES
from ..security.tokens import generate_tenant_scoped_token, hash_opaque_token, tenant_id_from_scoped_token
from .audit import RequestMeta, append_audit_event, verify_audit_chain
from .auth import normalise_email, revoke_user_sessions
from .tenants import Principal


def _member_out(membership: Membership, user: User) -> MemberOut:
    return MemberOut(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=membership.role,
        status=membership.status,
        mfa_enabled=user.mfa_enabled,
        user_status=user.status,
        created_at=membership.created_at,
        updated_at=membership.updated_at,
    )


def list_members(db: Session, tenant_id: uuid.UUID) -> list[MemberOut]:
    set_tenant_context(db, tenant_id)
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.tenant_id == tenant_id)
        .order_by(Membership.created_at.asc())
    ).all()
    return [_member_out(membership, user) for membership, user in rows]


def _get_member_row(
    db: Session, tenant_id: uuid.UUID, user_id: uuid.UUID
) -> tuple[Membership, User] | None:
    row = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.tenant_id == tenant_id, Membership.user_id == user_id)
    ).first()
    if row is None:
        return None
    return row[0], row[1]


def invite_member(
    db: Session,
    settings: Settings,
    principal: Principal,
    *,
    email: str,
    role: Role,
    meta: RequestMeta,
) -> tuple[Invitation, str]:
    if role not in ASSIGNABLE_ROLES:
        raise AppError(422, "member.role_not_assignable", "This role cannot be assigned by invitation.")
    normalised_email = normalise_email(email)
    now = utcnow()
    tenant_id = principal.tenant.id
    set_tenant_context(db, tenant_id)

    existing = db.scalar(
        select(Membership)
        .join(User, User.id == Membership.user_id)
        .where(Membership.tenant_id == tenant_id, User.email == normalised_email)
    )
    if existing is not None:
        if existing.status == MembershipStatus.ACTIVE:
            raise AppError(409, "member.already_exists", "This person is already a member.")
        raise AppError(409, "member.inactive_exists", "This person has a suspended membership.")

    pending = db.scalar(
        select(Invitation).where(
            Invitation.tenant_id == tenant_id,
            Invitation.email == normalised_email,
            Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None),
            Invitation.expires_at > now,
        )
    )
    if pending is not None:
        raise AppError(
            409, "invitation.pending_exists", "An active invitation already exists for this email."
        )

    raw_token = generate_tenant_scoped_token(tenant_id)
    invitation = Invitation(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        email=normalised_email,
        role=role,
        token_hash=hash_opaque_token(raw_token),
        invited_by_user_id=principal.user.id,
        expires_at=now + timedelta(hours=settings.invitation_hours),
        created_at=now,
    )
    db.add(invitation)
    db.flush()
    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="member.invited",
        resource_type="invitation",
        resource_id=invitation.id,
        actor_user_id=principal.user.id,
        details={
            "email": normalised_email,
            "role": role.value,
            "expires_at": invitation.expires_at.isoformat(),
        },
        meta=meta,
    )
    return invitation, raw_token


def accept_invitation(
    db: Session,
    *,
    token: str,
    full_name: str | None,
    password: str,
    meta: RequestMeta,
) -> Invitation:
    now = utcnow()
    scoped_tenant_id = tenant_id_from_scoped_token(token)
    invalid = AppError(
        400,
        "invitation.invalid",
        "This invitation is invalid, expired or already used.",
    )
    if scoped_tenant_id is None:
        raise invalid
    set_tenant_context(db, scoped_tenant_id)
    invitation = db.scalar(
        select(Invitation)
        .where(Invitation.token_hash == hash_opaque_token(token), Invitation.tenant_id == scoped_tenant_id)
        .with_for_update()
    )
    if invitation is None or invitation.accepted_at is not None or invitation.revoked_at is not None:
        raise invalid
    if invitation.expires_at <= now:
        raise invalid
    tenant = db.get(Tenant, invitation.tenant_id)
    if tenant is None or tenant.status != TenantStatus.ACTIVE:
        raise invalid
    if invitation.role not in ASSIGNABLE_ROLES:
        raise invalid

    user = db.scalar(select(User).where(User.email == invitation.email))
    if user is not None:
        if user.status != UserStatus.ACTIVE:
            raise invalid
        if user.locked_until is not None and user.locked_until > now:
            raise invalid
        if not verify_password(user.password_hash, password):
            raise invalid
        existing = db.scalar(
            select(Membership).where(
                Membership.tenant_id == invitation.tenant_id, Membership.user_id == user.id
            )
        )
        if existing is not None:
            raise AppError(409, "member.exists", "This account already has a membership in the workspace.")
    else:
        cleaned_name = " ".join((full_name or "").split())
        if len(cleaned_name) < 2:
            raise AppError(422, "full_name.required", "Provide your full name to create an account.")
        validate_password_strength(password, email=invitation.email, full_name=cleaned_name)
        user = User(
            id=uuid.uuid4(),
            email=invitation.email,
            full_name=cleaned_name,
            password_hash=hash_password(password),
            status=UserStatus.ACTIVE,
            created_at=now,
            updated_at=now,
        )
        db.add(user)
        db.flush()

    membership = Membership(
        tenant_id=invitation.tenant_id,
        user_id=user.id,
        role=invitation.role,
        status=MembershipStatus.ACTIVE,
        invited_by_user_id=invitation.invited_by_user_id,
        created_at=now,
        updated_at=now,
    )
    db.add(membership)
    invitation.accepted_at = now
    db.flush()
    append_audit_event(
        db,
        tenant_id=invitation.tenant_id,
        action="member.joined",
        resource_type="member",
        resource_id=user.id,
        actor_user_id=user.id,
        details={"role": invitation.role.value, "invitation_id": str(invitation.id)},
        meta=meta,
    )
    return invitation


def update_member(
    db: Session,
    principal: Principal,
    *,
    target_user_id: uuid.UUID,
    changes: MemberUpdateRequest,
    meta: RequestMeta,
) -> MemberOut:
    row = _get_member_row(db, principal.tenant.id, target_user_id)
    if row is None:
        raise NotFoundError("Member not found.")
    membership, user = row
    now = utcnow()
    set_tenant_context(db, principal.tenant.id)

    if target_user_id == principal.user.id:
        raise AppError(409, "member.self_change", "You cannot change your own role or status.")
    if membership.role == Role.OWNER:
        raise AppError(
            409,
            "member.owner_locked",
            "The organisation owner cannot be changed in Phase 1. Ownership transfer is planned.",
        )
    if changes.role is not None and changes.role not in ASSIGNABLE_ROLES:
        raise AppError(422, "member.role_not_assignable", "This role cannot be assigned in Phase 1.")

    applied: dict[str, Any] = {}
    if changes.role is not None and changes.role != membership.role:
        applied["role"] = {"from": membership.role.value, "to": changes.role.value}
        membership.role = changes.role

    if changes.status is not None and changes.status != membership.status:
        if changes.status == MembershipStatus.SUSPENDED:
            active_owners = db.scalar(
                select(func.count())
                .select_from(Membership)
                .where(
                    Membership.tenant_id == principal.tenant.id,
                    Membership.role == Role.OWNER,
                    Membership.status == MembershipStatus.ACTIVE,
                )
            ) or 0
            if membership.role == Role.OWNER and active_owners <= 1:
                raise AppError(409, "member.last_owner", "The last active owner cannot be suspended.")
            revoke_user_sessions(
                db,
                tenant_id=principal.tenant.id,
                user_id=user.id,
                reason="membership_suspended",
                now=now,
            )
        applied["status"] = {"from": membership.status.value, "to": changes.status.value}
        membership.status = changes.status

    if not applied:
        return _member_out(membership, user)

    membership.updated_at = now
    append_audit_event(
        db,
        tenant_id=principal.tenant.id,
        action="member.updated",
        resource_type="member",
        resource_id=user.id,
        actor_user_id=principal.user.id,
        details={"changes": applied},
        meta=meta,
    )
    db.flush()
    return _member_out(membership, user)


def list_audit_events(
    db: Session,
    tenant_id: uuid.UUID,
    *,
    limit: int,
    before_sequence: int | None = None,
    action: str | None = None,
    outcome: AuditOutcome | None = None,
) -> AuditListResponse:
    query = select(AuditEvent).where(AuditEvent.tenant_id == tenant_id)
    set_tenant_context(db, tenant_id)
    if before_sequence is not None:
        query = query.where(AuditEvent.sequence < before_sequence)
    if action:
        query = query.where(AuditEvent.action == action)
    if outcome is not None:
        query = query.where(AuditEvent.outcome == outcome)
    rows = list(db.scalars(query.order_by(AuditEvent.sequence.desc()).limit(limit + 1)))
    has_more = len(rows) > limit
    return AuditListResponse(
        items=[AuditEventOut.model_validate(row) for row in rows[:limit]],
        has_more=has_more,
    )


def verify_tenant_audit(db: Session, tenant_id: uuid.UUID) -> AuditVerifyResponse:
    return AuditVerifyResponse(**verify_audit_chain(db, tenant_id))
