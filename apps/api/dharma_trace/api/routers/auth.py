from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from ...config import Settings
from ...errors import AppError, AuthError
from ...models import Tenant
from ...schemas import (
    AcceptInvitationRequest,
    AcceptInvitationResponse,
    LoginRequest,
    LoginResponse,
    MeResponse,
    MessageResponse,
    MfaActivateResponse,
    MfaCodeRequest,
    MfaDisableRequest,
    MfaEnrollResponse,
    MfaRequiredResponse,
    MfaVerifyRequest,
    RegisterOrganizationRequest,
    SessionOut,
    TenantOut,
    TokenResponse,
    UserOut,
)
from ...security.rbac import permissions_for
from ...services import auth as auth_service
from ...services import members as member_service
from ...services.audit import RequestMeta
from ...services.auth import LoginResult, normalise_email
from ...services.tenants import Principal
from ..deps import (
    REFRESH_COOKIE,
    account_rate_limit,
    clear_auth_cookies,
    get_app_settings,
    get_db,
    get_meta,
    get_principal,
    rate_limit,
    set_auth_cookies,
)

router = APIRouter(prefix="/auth", tags=["authentication"])


def _token_response(result: LoginResult) -> TokenResponse:
    assert result.tokens is not None
    return TokenResponse(
        access_token=result.tokens.access_token,
        expires_in=result.tokens.expires_in,
        csrf_token=result.tokens.csrf_token,
        user=UserOut.model_validate(result.user),
        tenant=TenantOut.model_validate(result.tenant),
        role=result.membership.role,
        permissions=permissions_for(result.membership.role),
    )


def _apply_session_cookies(response: Response, settings: Settings, result: LoginResult) -> None:
    assert result.tokens is not None
    set_auth_cookies(
        response,
        settings,
        access_token=result.tokens.access_token,
        refresh_token=result.tokens.refresh_token,
        expires_in=result.tokens.expires_in,
        csrf_token=result.tokens.csrf_token,
    )


@router.post(
    "/register-organization",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit("register-ip", 5, 3600))],
)
def register_organization(
    payload: RegisterOrganizationRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> TokenResponse:
    result = auth_service.register_organization(
        db,
        settings,
        organization_name=payload.organization_name,
        tenant_slug=payload.tenant_slug,
        jurisdiction=payload.jurisdiction,
        full_name=payload.full_name,
        email=str(payload.email),
        password=payload.password,
        meta=meta,
    )
    db.commit()
    _apply_session_cookies(response, settings, result)
    return _token_response(result)


@router.post(
    "/login",
    response_model=LoginResponse,
    dependencies=[Depends(rate_limit("login-ip", 30, 300))],
)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> LoginResponse:
    account_rate_limit(
        request,
        scope="login-account",
        identity=f"{payload.tenant_slug}:{normalise_email(str(payload.email))}",
        limit=10,
        window_seconds=900,
    )
    result = auth_service.login(
        db,
        settings,
        tenant_slug=payload.tenant_slug,
        email=str(payload.email),
        password=payload.password,
        meta=meta,
    )
    if result.mfa_required:
        db.commit()
        assert result.challenge_token is not None and result.challenge_expires_in is not None
        return MfaRequiredResponse(
            challenge_token=result.challenge_token, expires_in=result.challenge_expires_in
        )
    db.commit()
    _apply_session_cookies(response, settings, result)
    return _token_response(result)


@router.post(
    "/mfa/verify",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit("mfa-verify-ip", 30, 300))],
)
def verify_mfa(
    payload: MfaVerifyRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> TokenResponse:
    result = auth_service.verify_mfa(
        db, settings, challenge_token=payload.challenge_token, code=payload.code, meta=meta
    )
    db.commit()
    _apply_session_cookies(response, settings, result)
    return _token_response(result)


@router.post(
    "/refresh",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit("refresh-ip", 120, 300))],
)
def refresh(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> TokenResponse:
    raw_refresh = request.cookies.get(REFRESH_COOKIE)
    if not raw_refresh:
        raise AuthError("Session expired. Sign in again.", "auth.invalid_refresh")
    result = auth_service.refresh_session(
        db, settings, raw_refresh_token=raw_refresh, meta=meta
    )
    db.commit()
    _apply_session_cookies(response, settings, result)
    return _token_response(result)


@router.post("/logout", response_model=MessageResponse)
def logout(
    response: Response,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> MessageResponse:
    auth_service.logout(db, principal, meta=meta)
    db.commit()
    clear_auth_cookies(response, settings)
    return MessageResponse(message="Signed out.")


@router.get("/me", response_model=MeResponse)
def me(principal: Principal = Depends(get_principal)) -> MeResponse:
    return MeResponse(**auth_service.me_response(principal))


@router.get("/sessions", response_model=list[SessionOut])
def sessions(
    principal: Principal = Depends(get_principal), db: Session = Depends(get_db)
) -> list[SessionOut]:
    return auth_service.list_sessions(db, principal)


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
def revoke_session(
    session_id: uuid.UUID,
    response: Response,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> MessageResponse:
    was_current = auth_service.revoke_own_session(
        db, principal, target_session_id=session_id, meta=meta
    )
    db.commit()
    if was_current:
        clear_auth_cookies(response, settings)
        return MessageResponse(message="Current session revoked. Sign in again.")
    return MessageResponse(message="Session revoked.")


@router.post("/mfa/enroll", response_model=MfaEnrollResponse)
def enroll_mfa(
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> MfaEnrollResponse:
    secret, uri = auth_service.begin_mfa_enrollment(db, settings, principal, meta=meta)
    db.commit()
    return MfaEnrollResponse(secret=secret, provisioning_uri=uri)


@router.post("/mfa/activate", response_model=MfaActivateResponse)
def activate_mfa(
    payload: MfaCodeRequest,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> MfaActivateResponse:
    recovery_codes = auth_service.activate_mfa(
        db, settings, principal, code=payload.code, meta=meta
    )
    db.commit()
    return MfaActivateResponse(recovery_codes=recovery_codes)


@router.post("/mfa/disable", response_model=MessageResponse)
def disable_mfa(
    payload: MfaDisableRequest,
    principal: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
) -> MessageResponse:
    auth_service.disable_mfa(
        db,
        settings,
        principal,
        password=payload.password,
        code=payload.code,
        meta=meta,
    )
    db.commit()
    return MessageResponse(message="Multi-factor authentication disabled. Other sessions were revoked.")


@router.post(
    "/accept-invitation",
    response_model=AcceptInvitationResponse,
    dependencies=[Depends(rate_limit("accept-invite-ip", 20, 3600))],
)
def accept_invitation(
    payload: AcceptInvitationRequest,
    db: Session = Depends(get_db),
    meta: RequestMeta = Depends(get_meta),
) -> AcceptInvitationResponse:
    invitation = member_service.accept_invitation(
        db,
        token=payload.token,
        full_name=payload.full_name,
        password=payload.password,
        meta=meta,
    )
    db.commit()
    tenant = db.get(Tenant, invitation.tenant_id)
    if tenant is None:
        raise AppError(500, "tenant.missing", "Workspace could not be loaded after acceptance.")
    return AcceptInvitationResponse(tenant_slug=tenant.slug)

