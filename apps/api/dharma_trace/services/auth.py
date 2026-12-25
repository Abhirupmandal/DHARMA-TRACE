from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import pyotp
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError, AuthError, NotFoundError
from ..models import (
    AuditOutcome,
    AuthSession,
    Membership,
    MembershipStatus,
    RecoveryCode,
    RefreshToken,
    Tenant,
    TenantStatus,
    User,
    UserStatus,
)
from ..schemas import SessionOut, TenantOut, UserOut
from ..security.crypto import SecretBox
from ..security.passwords import (
    hash_password,
    needs_rehash,
    validate_password_strength,
    verify_dummy_password,
    verify_password,
)
from ..security.rbac import permissions_for
from ..security.tokens import (
    TokenError,
    create_access_token,
    create_mfa_challenge_token,
    decode_access_token,
    decode_mfa_challenge_token,
    generate_opaque_token,
    generate_tenant_scoped_token,
    hash_opaque_token,
    tenant_id_from_scoped_token,
)
from .audit import RequestMeta, append_audit_event
from .tenants import Principal, get_tenant_by_slug, provision_tenant

RECOVERY_CODE_COUNT = 10


@dataclass(frozen=True)
class IssuedTokens:
    access_token: str
    refresh_token: str
    refresh_expires_at: datetime
    expires_in: int
    csrf_token: str
    session_id: uuid.UUID


@dataclass(frozen=True)
class LoginResult:
    user: User
    tenant: Tenant
    membership: Membership
    tokens: IssuedTokens | None = None
    challenge_token: str | None = None
    challenge_expires_in: int | None = None

    @property
    def mfa_required(self) -> bool:
        return self.tokens is None


def normalise_email(email: str) -> str:
    return email.strip().lower()


def _secret_box(settings: Settings) -> SecretBox:
    return SecretBox(settings.mfa_key_bytes)


def _membership_for(db: Session, tenant_id: uuid.UUID, user_id: uuid.UUID) -> Membership | None:
    return db.scalar(
        select(Membership).where(Membership.tenant_id == tenant_id, Membership.user_id == user_id)
    )


def _recovery_hash(user_id: uuid.UUID, code: str) -> str:
    normalised = code.replace("-", "").replace(" ", "").strip().upper()
    return hashlib.sha256(f"{user_id}:{normalised}".encode()).hexdigest()


def _register_failed_attempt(user: User, settings: Settings, now: datetime) -> None:
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= settings.lockout_threshold:
        user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
        user.failed_login_attempts = 0


def _failure_audit(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    action: str,
    reason: str,
    meta: RequestMeta,
    actor_user_id: uuid.UUID | None = None,
    resource_type: str = "auth_session",
    resource_id: str | None = None,
    persist: bool = True,
) -> None:
    append_audit_event(
        db,
        tenant_id=tenant_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=AuditOutcome.FAILURE,
        actor_user_id=actor_user_id,
        details={"reason": reason},
        meta=meta,
    )
    if persist:
        db.commit()


def _create_session(
    db: Session,
    settings: Settings,
    *,
    user: User,
    membership: Membership,
    amr: tuple[str, ...],
    now: datetime,
    meta: RequestMeta,
) -> IssuedTokens:
    session_id = uuid.uuid4()
    set_tenant_context(db, membership.tenant_id)
    session_expires_at = now + timedelta(days=settings.session_absolute_days)
    session = AuthSession(
        id=session_id,
        tenant_id=membership.tenant_id,
        user_id=user.id,
        amr=",".join(amr),
        expires_at=session_expires_at,
        ip_address=meta.ip_address,
        user_agent=meta.user_agent,
        created_at=now,
        last_used_at=now,
    )
    db.add(session)

    refresh_raw = generate_tenant_scoped_token(membership.tenant_id)
    refresh_row = RefreshToken(
        id=uuid.uuid4(),
        session_id=session_id,
        tenant_id=membership.tenant_id,
        user_id=user.id,
        token_hash=hash_opaque_token(refresh_raw),
        expires_at=min(now + timedelta(days=settings.refresh_token_days), session_expires_at),
        created_at=now,
    )
    db.add(refresh_row)
    db.flush()

    access_token, _ = create_access_token(
        settings,
        user_id=user.id,
        tenant_id=membership.tenant_id,
        session_id=session_id,
        role=membership.role.value,
        amr=amr,
        now=now,
    )
    return IssuedTokens(
        access_token=access_token,
        refresh_token=refresh_raw,
        refresh_expires_at=refresh_row.expires_at,
        expires_in=settings.access_token_minutes * 60,
        csrf_token=generate_opaque_token(),
        session_id=session_id,
    )


def _complete_login(
    db: Session,
    settings: Settings,
    *,
    user: User,
    tenant: Tenant,
    membership: Membership,
    amr: tuple[str, ...],
    action: str,
    details: dict | None,
    now: datetime,
    meta: RequestMeta,
) -> LoginResult:
    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    tokens = _create_session(
        db, settings, user=user, membership=membership, amr=amr, now=now, meta=meta
    )
    append_audit_event(
        db,
        tenant_id=tenant.id,
        action=action,
        resource_type="auth_session",
        resource_id=tokens.session_id,
        actor_user_id=user.id,
        details=details or {"amr": list(amr)},
        meta=meta,
    )
    db.flush()
    return LoginResult(user=user, tenant=tenant, membership=membership, tokens=tokens)


def register_organization(
    db: Session,
    settings: Settings,
    *,
    organization_name: str,
    tenant_slug: str,
    jurisdiction: str,
    full_name: str,
    email: str,
    password: str,
    meta: RequestMeta,
) -> LoginResult:
    normalised_email = normalise_email(email)
    validate_password_strength(password, email=normalised_email, full_name=full_name)

    if get_tenant_by_slug(db, tenant_slug) is not None:
        raise AppError(409, "tenant.slug_taken", "That workspace address is already in use.")
    if db.scalar(select(User.id).where(User.email == normalised_email)) is not None:
        raise AppError(409, "account.email_taken", "An account with this email already exists.")

    now = utcnow()
    owner = User(
        id=uuid.uuid4(),
        email=normalised_email,
        full_name=full_name,
        password_hash=hash_password(password),
        status=UserStatus.ACTIVE,
        created_at=now,
        updated_at=now,
    )
    tenant, membership, _ = provision_tenant(
        db,
        settings,
        tenant_id=uuid.uuid4(),
        slug=tenant_slug,
        name=organization_name,
        jurisdiction=jurisdiction,
        owner=owner,
        meta=meta,
    )
    return _complete_login(
        db,
        settings,
        user=owner,
        tenant=tenant,
        membership=membership,
        amr=("pwd",),
        action="auth.registration_completed",
        details={"amr": ["pwd"], "organisation_created": True},
        now=now,
        meta=meta,
    )


def login(
    db: Session,
    settings: Settings,
    *,
    tenant_slug: str,
    email: str,
    password: str,
    meta: RequestMeta,
) -> LoginResult:
    tenant = get_tenant_by_slug(db, tenant_slug)
    if tenant is None:
        verify_dummy_password(password)
        raise AuthError()
    set_tenant_context(db, tenant.id)

    normalised_email = normalise_email(email)
    user = db.scalar(select(User).where(User.email == normalised_email))
    if user is None:
        _failure_audit(
            db, tenant_id=tenant.id, action="auth.login_failed", reason="unknown_account", meta=meta
        )
        verify_dummy_password(password)
        raise AuthError()

    membership = _membership_for(db, tenant.id, user.id)
    now = utcnow()

    if user.locked_until is not None:
        if user.locked_until > now:
            _failure_audit(
                db,
                tenant_id=tenant.id,
                action="auth.login_failed",
                reason="temporarily_locked",
                meta=meta,
                actor_user_id=user.id if membership else None,
            )
            raise AuthError()
        user.failed_login_attempts = 0
        user.locked_until = None

    if (
        tenant.status != TenantStatus.ACTIVE
        or user.status != UserStatus.ACTIVE
        or membership is None
        or membership.status != MembershipStatus.ACTIVE
    ):
        _failure_audit(
            db,
            tenant_id=tenant.id,
            action="auth.login_failed",
            reason="account_or_membership_inactive",
            meta=meta,
            actor_user_id=user.id if membership else None,
        )
        verify_dummy_password(password)
        raise AuthError()

    if not verify_password(user.password_hash, password):
        _register_failed_attempt(user, settings, now)
        _failure_audit(
            db,
            tenant_id=tenant.id,
            action="auth.login_failed",
            reason="bad_password",
            meta=meta,
            actor_user_id=user.id,
        )
        raise AuthError()

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    if user.mfa_enabled:
        challenge_token, _, challenge_ttl = create_mfa_challenge_token(
            settings, user_id=user.id, tenant_id=tenant.id, now=now
        )
        append_audit_event(
            db,
            tenant_id=tenant.id,
            action="auth.mfa_challenge_issued",
            resource_type="user",
            resource_id=user.id,
            actor_user_id=user.id,
            details={"method": "password"},
            meta=meta,
        )
        db.flush()
        return LoginResult(
            user=user,
            tenant=tenant,
            membership=membership,
            challenge_token=challenge_token,
            challenge_expires_in=challenge_ttl,
        )

    return _complete_login(
        db,
        settings,
        user=user,
        tenant=tenant,
        membership=membership,
        amr=("pwd",),
        action="auth.login_succeeded",
        details={"amr": ["pwd"], "mfa": False},
        now=now,
        meta=meta,
    )


def _consume_recovery_code(db: Session, user_id: uuid.UUID, code: str, now: datetime) -> bool:
    wanted = _recovery_hash(user_id, code)
    codes = list(
        db.scalars(
            select(RecoveryCode).where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))
        )
    )
    for row in codes:
        if hmac.compare_digest(row.code_hash, wanted):
            row.used_at = now
            return True
    return False


def _verify_totp(db: Session, settings: Settings, user: User, code: str, now: datetime) -> str | None:
    """Verify a TOTP code. Returns 'totp' on success, None on failure or stale step."""
    if not user.mfa_enabled or user.mfa_secret_encrypted is None:
        return None
    cleaned = code.strip()
    if not (cleaned.isdigit() and len(cleaned) == 6):
        return None
    secret = _secret_box(settings).decrypt(
        user.mfa_secret_encrypted, purpose="mfa-seed", subject=str(user.id)
    ).decode("utf-8")
    totp = pyotp.TOTP(secret)
    current_step = int(now.timestamp()) // 30
    for candidate in (current_step, current_step - 1, current_step + 1):
        expected = totp.at(candidate * 30)
        if hmac.compare_digest(expected, cleaned):
            if user.mfa_last_used_step is not None and candidate <= user.mfa_last_used_step:
                return None
            user.mfa_last_used_step = candidate
            return "totp"
    return None


def _verify_recovery_code(db: Session, user_id: uuid.UUID, code: str, now: datetime) -> str | None:
    """Verify a single-use recovery code. Returns 'recovery' on success, None on failure."""
    cleaned = code.strip().upper().replace("-", "").replace(" ", "")
    wanted = hashlib.sha256(f"{user_id}:{cleaned}".encode()).hexdigest()
    codes = list(
        db.scalars(
            select(RecoveryCode).where(RecoveryCode.user_id == user_id, RecoveryCode.used_at.is_(None))
        )
    )
    for row in codes:
        if hmac.compare_digest(row.code_hash, wanted):
            row.used_at = now
            return "recovery"
    return None


def _verify_second_factor(
    db: Session, settings: Settings, user: User, code: str, now: datetime
) -> str | None:
    method = _verify_totp(db, settings, user, code, now)
    if method is not None:
        return method
    return _verify_recovery_code(db, user.id, code, now)


def confirm_reauthentication(
    db: Session,
    settings: Settings,
    *,
    user: User,
    password: str,
    code: str,
    now: datetime | None = None,
) -> str:
    """Confirm password and a fresh second factor for a sensitive action.

    Returns ``totp`` or ``recovery``. TOTP steps and recovery codes are
    single use, like sign-in. Raises ``auth.mfa_required`` when the account
    has no active MFA and a generic ``auth.reauth_failed`` otherwise.
    """

    if not user.mfa_enabled or user.mfa_secret_encrypted is None:
        raise AppError(
            409,
            "auth.mfa_required",
            "Enable multi-factor authentication before this action.",
        )
    current = now or utcnow()
    method = None
    if verify_password(user.password_hash, password):
        method = _verify_second_factor(db, settings, user, code, current)
    if method is None:
        _register_failed_attempt(user, settings, current)
        raise AppError(
            403,
            "auth.reauth_failed",
            "Password or verification code is incorrect.",
        )
    user.failed_login_attempts = 0
    user.locked_until = None
    return method


def verify_mfa(
    db: Session,
    settings: Settings,
    *,
    challenge_token: str,
    code: str,
    meta: RequestMeta,
) -> LoginResult:
    try:
        claims = decode_mfa_challenge_token(settings, challenge_token)
    except TokenError as exc:
        raise AuthError("Verification session expired. Sign in again.", "auth.mfa_invalid") from exc

    set_tenant_context(db, claims.tenant_id)
    tenant = db.get(Tenant, claims.tenant_id)
    user = db.get(User, claims.user_id)
    if tenant is None or user is None:
        raise AuthError("Verification session expired. Sign in again.", "auth.mfa_invalid")
    membership = _membership_for(db, tenant.id, user.id)
    now = utcnow()

    if user.locked_until is not None and user.locked_until > now:
        _failure_audit(
            db,
            tenant_id=tenant.id,
            action="auth.mfa_failed",
            reason="temporarily_locked",
            meta=meta,
            actor_user_id=user.id,
        )
        raise AuthError("Too many attempts. Try again later.", "auth.mfa_locked")

    blocked = (
        tenant.status != TenantStatus.ACTIVE
        or user.status != UserStatus.ACTIVE
        or membership is None
        or membership.status != MembershipStatus.ACTIVE
    )
    method = None if blocked else _verify_second_factor(db, settings, user, code, now)
    if method is None:
        _register_failed_attempt(user, settings, now)
        _failure_audit(
            db,
            tenant_id=tenant.id,
            action="auth.mfa_failed",
            reason="account_or_membership_inactive" if blocked else "invalid_code",
            meta=meta,
            actor_user_id=user.id if membership else None,
        )
        raise AuthError("Invalid verification code.", "auth.mfa_invalid")

    assert membership is not None
    amr = ("pwd", "otp" if method == "totp" else "recovery")
    return _complete_login(
        db,
        settings,
        user=user,
        tenant=tenant,
        membership=membership,
        amr=amr,
        action="auth.login_succeeded",
        details={"amr": list(amr), "mfa_method": method},
        now=now,
        meta=meta,
    )


def _revoke_session_and_tokens(db: Session, session_id: uuid.UUID, reason: str, now: datetime) -> None:
    session = db.get(AuthSession, session_id)
    if session is not None and session.revoked_at is None:
        session.revoked_at = now
        session.revoked_reason = reason
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.session_id == session_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def revoke_user_sessions(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID,
    reason: str,
    now: datetime,
    except_session_id: uuid.UUID | None = None,
) -> None:
    set_tenant_context(db, tenant_id)
    query = select(AuthSession).where(
        AuthSession.tenant_id == tenant_id,
        AuthSession.user_id == user_id,
        AuthSession.revoked_at.is_(None),
    )
    if except_session_id is not None:
        query = query.where(AuthSession.id != except_session_id)
    sessions = list(db.scalars(query))
    for session in sessions:
        session.revoked_at = now
        session.revoked_reason = reason
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.session_id == session.id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )


def refresh_session(
    db: Session, settings: Settings, *, raw_refresh_token: str, meta: RequestMeta
) -> LoginResult:
    scoped_tenant_id = tenant_id_from_scoped_token(raw_refresh_token)
    if scoped_tenant_id is None:
        raise AuthError("Session expired. Sign in again.", "auth.invalid_refresh")
    set_tenant_context(db, scoped_tenant_id)
    token_hash = hash_opaque_token(raw_refresh_token)
    row = db.scalar(
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_hash, RefreshToken.tenant_id == scoped_tenant_id)
        .with_for_update()
    )
    if row is None:
        raise AuthError("Session expired. Sign in again.", "auth.invalid_refresh")
    now = utcnow()
    session = db.get(AuthSession, row.session_id)
    if session is None or session.revoked_at is not None or session.expires_at <= now:
        raise AuthError("Session expired. Sign in again.", "auth.invalid_refresh")

    if row.used_at is not None:
        _revoke_session_and_tokens(db, session.id, "refresh_token_reuse", now)
        append_audit_event(
            db,
            tenant_id=session.tenant_id,
            action="auth.refresh_reuse_detected",
            resource_type="auth_session",
            resource_id=session.id,
            outcome=AuditOutcome.FAILURE,
            actor_user_id=session.user_id,
            details={"reason": "refresh_token_reuse"},
            meta=meta,
        )
        db.commit()
        raise AuthError("Session revoked. Sign in again.", "auth.refresh_reuse")

    if row.revoked_at is not None or row.expires_at <= now:
        raise AuthError("Session expired. Sign in again.", "auth.invalid_refresh")

    user = db.get(User, row.user_id)
    tenant = db.get(Tenant, row.tenant_id)
    membership = _membership_for(db, row.tenant_id, row.user_id)
    if (
        user is None
        or tenant is None
        or membership is None
        or user.status != UserStatus.ACTIVE
        or tenant.status != TenantStatus.ACTIVE
        or membership.status != MembershipStatus.ACTIVE
    ):
        _revoke_session_and_tokens(db, session.id, "principal_inactive", now)
        append_audit_event(
            db,
            tenant_id=session.tenant_id,
            action="auth.refresh_failed",
            resource_type="auth_session",
            resource_id=session.id,
            outcome=AuditOutcome.FAILURE,
            actor_user_id=session.user_id,
            details={"reason": "principal_inactive"},
            meta=meta,
        )
        db.commit()
        raise AuthError("Session expired. Sign in again.", "auth.invalid_refresh")

    new_raw = generate_tenant_scoped_token(session.tenant_id)
    new_row = RefreshToken(
        id=uuid.uuid4(),
        session_id=session.id,
        tenant_id=session.tenant_id,
        user_id=session.user_id,
        token_hash=hash_opaque_token(new_raw),
        expires_at=min(now + timedelta(days=settings.refresh_token_days), session.expires_at),
        created_at=now,
    )
    db.add(new_row)
    db.flush()
    row.used_at = now
    row.replaced_by_token_id = new_row.id
    session.last_used_at = now

    amr = tuple(part for part in session.amr.split(",") if part)
    access_token, _ = create_access_token(
        settings,
        user_id=user.id,
        tenant_id=tenant.id,
        session_id=session.id,
        role=membership.role.value,
        amr=amr,
        now=now,
    )
    append_audit_event(
        db,
        tenant_id=tenant.id,
        action="auth.token_refreshed",
        resource_type="auth_session",
        resource_id=session.id,
        actor_user_id=user.id,
        details={"refresh_token_rotated": True},
        meta=meta,
    )
    db.flush()
    return LoginResult(
        user=user,
        tenant=tenant,
        membership=membership,
        tokens=IssuedTokens(
            access_token=access_token,
            refresh_token=new_raw,
            refresh_expires_at=new_row.expires_at,
            expires_in=settings.access_token_minutes * 60,
            csrf_token=generate_opaque_token(),
            session_id=session.id,
        ),
    )


def logout(db: Session, principal: Principal, *, meta: RequestMeta) -> None:
    now = utcnow()
    _revoke_session_and_tokens(db, principal.session.id, "logout", now)
    append_audit_event(
        db,
        tenant_id=principal.tenant.id,
        action="auth.logout",
        resource_type="auth_session",
        resource_id=principal.session.id,
        actor_user_id=principal.user.id,
        details={},
        meta=meta,
    )
    db.flush()


def authenticate_access(db: Session, settings: Settings, token: str) -> Principal:
    try:
        claims = decode_access_token(settings, token)
    except TokenError as exc:
        raise AuthError("Invalid or expired access token.", "auth.invalid_token") from exc

    set_tenant_context(db, claims.tenant_id)
    now = utcnow()
    session = db.get(AuthSession, claims.session_id)
    if (
        session is None
        or session.revoked_at is not None
        or session.expires_at <= now
        or session.user_id != claims.user_id
        or session.tenant_id != claims.tenant_id
    ):
        raise AuthError("Invalid or expired access token.", "auth.invalid_token")

    user = db.get(User, claims.user_id)
    tenant = db.get(Tenant, claims.tenant_id)
    membership = _membership_for(db, claims.tenant_id, claims.user_id)
    if (
        user is None
        or tenant is None
        or membership is None
        or user.status != UserStatus.ACTIVE
        or tenant.status != TenantStatus.ACTIVE
        or membership.status != MembershipStatus.ACTIVE
    ):
        raise AuthError("Invalid or expired access token.", "auth.invalid_token")

    return Principal(user=user, tenant=tenant, membership=membership, session=session)


def list_sessions(db: Session, principal: Principal) -> list[SessionOut]:
    sessions = list(
        db.scalars(
            select(AuthSession)
            .where(
                AuthSession.tenant_id == principal.tenant.id,
                AuthSession.user_id == principal.user.id,
            )
            .order_by(AuthSession.created_at.desc())
        )
    )
    return [
        SessionOut(
            id=session.id,
            amr=[part for part in session.amr.split(",") if part],
            ip_address=session.ip_address,
            user_agent=session.user_agent,
            created_at=session.created_at,
            last_used_at=session.last_used_at,
            expires_at=session.expires_at,
            revoked_at=session.revoked_at,
            current=session.id == principal.session.id,
        )
        for session in sessions
    ]


def revoke_own_session(
    db: Session,
    principal: Principal,
    *,
    target_session_id: uuid.UUID,
    meta: RequestMeta,
) -> bool:
    """Revoke one of the caller's sessions. Returns True when the current session was revoked."""

    target = db.get(AuthSession, target_session_id)
    if (
        target is None
        or target.tenant_id != principal.tenant.id
        or target.user_id != principal.user.id
    ):
        raise NotFoundError("Session not found.")
    is_current = target.id == principal.session.id
    if target.revoked_at is None:
        now = utcnow()
        _revoke_session_and_tokens(db, target.id, "revoked_by_user", now)
        append_audit_event(
            db,
            tenant_id=principal.tenant.id,
            action="auth.session_revoked",
            resource_type="auth_session",
            resource_id=target.id,
            actor_user_id=principal.user.id,
            details={"current_session": is_current},
            meta=meta,
        )
        db.flush()
    return is_current


def begin_mfa_enrollment(
    db: Session, settings: Settings, principal: Principal, *, meta: RequestMeta
) -> tuple[str, str]:
    user = db.get(User, principal.user.id)
    assert user is not None
    if user.mfa_enabled:
        raise AppError(409, "auth.mfa_already_enabled", "Multi-factor authentication is already active.")

    secret = pyotp.random_base32(length=32)
    user.mfa_pending_secret_encrypted = _secret_box(settings).encrypt(
        secret.encode("utf-8"), purpose="mfa-seed", subject=str(user.id)
    )
    append_audit_event(
        db,
        tenant_id=principal.tenant.id,
        action="auth.mfa_enrollment_started",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        meta=meta,
    )
    db.flush()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="DHARMA TRACE")
    return secret, uri


def _generate_recovery_codes() -> list[str]:
    raw_codes = [secrets.token_hex(6).upper() for _ in range(RECOVERY_CODE_COUNT)]
    return [f"{code[0:4]}-{code[4:8]}-{code[8:12]}" for code in raw_codes]


def activate_mfa(
    db: Session, settings: Settings, principal: Principal, *, code: str, meta: RequestMeta
) -> list[str]:
    user = db.get(User, principal.user.id)
    assert user is not None
    if user.mfa_enabled:
        raise AppError(409, "auth.mfa_already_enabled", "Multi-factor authentication is already active.")
    if user.mfa_pending_secret_encrypted is None:
        raise AppError(409, "auth.mfa_not_started", "Start MFA enrolment before activation.")

    secret = _secret_box(settings).decrypt(
        user.mfa_pending_secret_encrypted, purpose="mfa-seed", subject=str(user.id)
    ).decode("utf-8")
    totp = pyotp.TOTP(secret)
    if not totp.verify(code.strip(), valid_window=1):
        raise AppError(422, "auth.mfa_invalid_code", "The verification code is not valid.")

    now = utcnow()
    user.mfa_enabled = True
    user.mfa_secret_encrypted = user.mfa_pending_secret_encrypted
    user.mfa_pending_secret_encrypted = None
    user.mfa_last_used_step = int(now.timestamp()) // 30

    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    recovery_codes = _generate_recovery_codes()
    for code_value in recovery_codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=_recovery_hash(user.id, code_value)))
    append_audit_event(
        db,
        tenant_id=principal.tenant.id,
        action="auth.mfa_enabled",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        meta=meta,
    )
    db.flush()
    return recovery_codes


def disable_mfa(
    db: Session,
    settings: Settings,
    principal: Principal,
    *,
    password: str,
    code: str,
    meta: RequestMeta,
) -> None:
    user = db.get(User, principal.user.id)
    assert user is not None
    if not user.mfa_enabled:
        raise AppError(409, "auth.mfa_not_enabled", "Multi-factor authentication is not active.")
    if not verify_password(user.password_hash, password):
        raise AppError(400, "auth.mfa_disable_failed", "Password or verification code is incorrect.")
    now = utcnow()
    method = _verify_second_factor(db, settings, user, code, now)
    if method is None:
        raise AppError(400, "auth.mfa_disable_failed", "Password or verification code is incorrect.")

    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_pending_secret_encrypted = None
    user.mfa_last_used_step = None
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    revoke_user_sessions(
        db,
        tenant_id=principal.tenant.id,
        user_id=user.id,
        reason="mfa_disabled",
        now=now,
        except_session_id=principal.session.id,
    )
    append_audit_event(
        db,
        tenant_id=principal.tenant.id,
        action="auth.mfa_disabled",
        resource_type="user",
        resource_id=user.id,
        actor_user_id=user.id,
        details={"verification_method": method},
        meta=meta,
    )
    db.flush()


def me_response(principal: Principal) -> dict:
    return {
        "user": UserOut.model_validate(principal.user),
        "tenant": TenantOut.model_validate(principal.tenant),
        "role": principal.membership.role,
        "permissions": permissions_for(principal.membership.role),
        "session": SessionOut(
            id=principal.session.id,
            amr=[part for part in principal.session.amr.split(",") if part],
            ip_address=principal.session.ip_address,
            user_agent=principal.session.user_agent,
            created_at=principal.session.created_at,
            last_used_at=principal.session.last_used_at,
            expires_at=principal.session.expires_at,
            revoked_at=principal.session.revoked_at,
            current=True,
        ),
    }
