from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import (
    AuditHead,
    AuthSession,
    Invitation,
    KeyStatus,
    Membership,
    MembershipStatus,
    Role,
    Tenant,
    TenantKey,
    TenantStatus,
    User,
    UserStatus,
)
from ..schemas import OverviewResponse, TenantKeyOut, TenantOut
from ..security.key_custody import KeyCustodyProvider, build_key_custody_provider
from .audit import GENESIS_HASH, RequestMeta, append_audit_event


@dataclass(frozen=True)
class Principal:
    user: User
    tenant: Tenant
    membership: Membership
    session: AuthSession


def key_manager(settings: Settings) -> KeyCustodyProvider:
    """Return a key custody provider based on runtime configuration.

    Uses the environment master key by default; switch to a KMS/HSM backend
    by setting DHARMA_KEY_CUSTODY_BACKEND=kms.
    """
    return build_key_custody_provider(settings)


def get_tenant_by_slug(db: Session, slug: str) -> Tenant | None:
    return db.scalar(select(Tenant).where(Tenant.slug == slug))


def get_active_key(db: Session, tenant_id: uuid.UUID) -> TenantKey:
    set_tenant_context(db, tenant_id)
    key = db.scalar(
        select(TenantKey)
        .where(TenantKey.tenant_id == tenant_id, TenantKey.status == KeyStatus.ACTIVE)
        .order_by(TenantKey.version.desc())
        .limit(1)
    )
    if key is None:
        raise AppError(500, "tenant.key_missing", "The tenant has no active encryption key")
    return key


def provision_tenant(
    db: Session,
    settings: Settings,
    *,
    tenant_id: uuid.UUID,
    slug: str,
    name: str,
    jurisdiction: str,
    owner: User,
    meta: RequestMeta,
) -> tuple[Tenant, Membership, TenantKey]:
    """Create a tenant, its first owner, audit head and wrapped DEK in one transaction."""

    tenant = Tenant(
        id=tenant_id,
        slug=slug,
        name=name,
        jurisdiction=jurisdiction,
        status=TenantStatus.ACTIVE,
    )
    db.add(tenant)
    db.flush()
    set_tenant_context(db, tenant.id)

    manager = key_manager(settings)
    dek = manager.generate_dek()
    wrapped = manager.wrap_dek(dek, tenant_id=tenant.id, version=1)
    key = TenantKey(
        tenant_id=tenant.id,
        version=1,
        wrapped_dek=wrapped,
        algorithm="AES-256-GCM",
        kek_id="env-v1",
        status=KeyStatus.ACTIVE,
    )
    db.add(key)
    db.add(AuditHead(tenant_id=tenant.id, last_sequence=0, last_hash=GENESIS_HASH))
    db.flush()

    owner.status = UserStatus.ACTIVE
    db.add(owner)
    db.flush()

    membership = Membership(
        tenant_id=tenant.id,
        user_id=owner.id,
        role=Role.OWNER,
        status=MembershipStatus.ACTIVE,
    )
    db.add(membership)
    db.flush()

    append_audit_event(
        db,
        tenant_id=tenant.id,
        action="tenant.provisioned",
        resource_type="tenant",
        resource_id=tenant.id,
        actor_user_id=owner.id,
        details={
            "slug": tenant.slug,
            "jurisdiction": tenant.jurisdiction,
            "encryption_key_version": key.version,
        },
        meta=meta,
    )
    return tenant, membership, key


def tenant_out(tenant: Tenant) -> TenantOut:
    return TenantOut.model_validate(tenant)


def key_out(key: TenantKey) -> TenantKeyOut:
    return TenantKeyOut.model_validate(key)


def rotate_tenant_key(
    db: Session,
    settings: Settings,
    *,
    principal: Principal,
    meta: RequestMeta,
) -> TenantKey:
    """Retire the active DEK version and wrap a new one. Retired keys stay for decryption.

    No tenant payload is re-encrypted here because Phase 1 stores no evidence.
    Phase 2 must add a re-wrap or re-encrypt job before retiring old key material
    for data-at-rest rotation.
    """

    set_tenant_context(db, principal.tenant.id)
    current_keys = list(
        db.scalars(
            select(TenantKey)
            .where(TenantKey.tenant_id == principal.tenant.id)
            .order_by(TenantKey.version.desc())
            .with_for_update()
        )
    )
    if not current_keys:
        raise AppError(500, "tenant.key_missing", "The tenant has no encryption key")
    active = next((key for key in current_keys if key.status == KeyStatus.ACTIVE), None)
    if active is None:
        raise AppError(500, "tenant.key_missing", "The tenant has no active encryption key")
    newest_version = current_keys[0].version
    now = utcnow()
    active.status = KeyStatus.RETIRED
    active.retired_at = now

    manager = key_manager(settings)
    new_version = newest_version + 1
    dek = manager.generate_dek()
    wrapped = manager.wrap_dek(dek, tenant_id=principal.tenant.id, version=new_version)
    new_key = TenantKey(
        tenant_id=principal.tenant.id,
        version=new_version,
        wrapped_dek=wrapped,
        algorithm="AES-256-GCM",
        kek_id="env-v1",
        status=KeyStatus.ACTIVE,
    )
    db.add(new_key)
    db.flush()
    append_audit_event(
        db,
        tenant_id=principal.tenant.id,
        action="tenant.key_rotated",
        resource_type="tenant_key",
        resource_id=new_key.id,
        actor_user_id=principal.user.id,
        details={"old_version": active.version, "new_version": new_version, "kek_id": new_key.kek_id},
        meta=meta,
    )
    return new_key


def list_tenant_keys(db: Session, tenant_id: uuid.UUID) -> list[TenantKey]:
    set_tenant_context(db, tenant_id)
    return list(
        db.scalars(
            select(TenantKey).where(TenantKey.tenant_id == tenant_id).order_by(TenantKey.version.desc())
        )
    )


def build_overview(db: Session, principal: Principal) -> OverviewResponse:
    tenant_id = principal.tenant.id
    set_tenant_context(db, tenant_id)
    now = utcnow()

    members = list(
        db.execute(
            select(Membership, User)
            .join(User, User.id == Membership.user_id)
            .where(Membership.tenant_id == tenant_id)
        )
    )
    active_members = [
        (membership, user)
        for membership, user in members
        if membership.status == MembershipStatus.ACTIVE and user.status == UserStatus.ACTIVE
    ]
    suspended = sum(1 for membership, _ in members if membership.status == MembershipStatus.SUSPENDED)

    active_sessions = db.scalar(
        select(func.count())
        .select_from(AuthSession)
        .where(
            AuthSession.tenant_id == tenant_id,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > now,
        )
    ) or 0
    pending_invitations = db.scalar(
        select(func.count())
        .select_from(Invitation)
        .where(
            Invitation.tenant_id == tenant_id,
            Invitation.accepted_at.is_(None),
            Invitation.revoked_at.is_(None),
            Invitation.expires_at > now,
        )
    ) or 0
    from ..models import AuditEvent

    audit_count = db.scalar(
        select(func.count()).select_from(AuditEvent).where(AuditEvent.tenant_id == tenant_id)
    ) or 0
    mfa_adopted = sum(1 for _, user in active_members if user.mfa_enabled)
    key = get_active_key(db, tenant_id)

    return OverviewResponse(
        tenant=tenant_out(principal.tenant),
        role=principal.membership.role,
        member_counts={
            "active": len(active_members),
            "suspended": suspended,
            "total": len(members),
        },
        active_sessions=active_sessions,
        audit_events=audit_count,
        current_key=key_out(key),
        mfa_adopted_members=mfa_adopted,
        pending_invitations=pending_invitations,
        platform_phase="Phase 1 - identity, security and tenant isolation",
    )
