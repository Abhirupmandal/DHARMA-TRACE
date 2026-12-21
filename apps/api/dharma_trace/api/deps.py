from __future__ import annotations

import hashlib
from collections.abc import Callable, Generator

from fastapi import Depends, Request, Response
from sqlalchemy.orm import Session

from ..config import Settings
from ..errors import AuthError, ForbiddenError
from ..models import AuditOutcome
from ..security.rbac import Permission, has_permission
from ..services.audit import RequestMeta, append_audit_event
from ..services.auth import authenticate_access
from ..services.tenants import Principal
from .rate_limit import RateLimiter, enforce_rate_limit

ACCESS_COOKIE = "dharma_access"
REFRESH_COOKIE = "dharma_refresh"
CSRF_COOKIE = "dharma_csrf"
CSRF_HEADER = "x-csrf-token"
REFRESH_COOKIE_PATH = "/api/v1/auth"


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Generator[Session, None, None]:
    session = request.app.state.session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_rate_limiter(request: Request) -> RateLimiter:
    return request.app.state.rate_limiter


def get_meta(request: Request) -> RequestMeta:
    client = request.client
    return RequestMeta(
        ip_address=client.host if client else None,
        user_agent=(request.headers.get("user-agent") or "")[:300] or None,
        request_id=getattr(request.state, "request_id", None),
    )


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def rate_limit(scope: str, limit: int, window_seconds: int) -> Callable[..., None]:
    def dependency(request: Request) -> None:
        settings = get_app_settings(request)
        enforce_rate_limit(
            get_rate_limiter(request),
            settings,
            key=f"{scope}:{client_ip(request)}",
            limit=limit,
            window_seconds=window_seconds,
        )

    return dependency


def account_rate_limit(
    request: Request, *, scope: str, identity: str, limit: int, window_seconds: int
) -> None:
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]
    enforce_rate_limit(
        get_rate_limiter(request),
        get_app_settings(request),
        key=f"{scope}:{digest}",
        limit=limit,
        window_seconds=window_seconds,
    )


def _extract_token(request: Request) -> str | None:
    authorization = request.headers.get("authorization")
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
        raise AuthError("Invalid authorization header.", "auth.invalid_token")
    return request.cookies.get(ACCESS_COOKIE)


def get_principal(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Principal:
    token = _extract_token(request)
    if not token:
        raise AuthError("Sign in to continue.", "auth.required")
    principal = authenticate_access(db, settings, token)
    request.state.principal = principal
    return principal


def require_permission(permission: Permission) -> Callable[..., Principal]:
    def dependency(
        request: Request,
        principal: Principal = Depends(get_principal),
        db: Session = Depends(get_db),
        meta: RequestMeta = Depends(get_meta),
    ) -> Principal:
        if has_permission(principal.membership.role, permission):
            return principal
        append_audit_event(
            db,
            tenant_id=principal.tenant.id,
            action="authz.denied",
            resource_type="permission",
            resource_id=permission.value,
            outcome=AuditOutcome.DENIED,
            actor_user_id=principal.user.id,
            details={"required_permission": permission.value, "role": principal.membership.role.value},
            meta=meta,
        )
        db.commit()
        raise ForbiddenError()

    return dependency


def set_auth_cookies(
    response: Response,
    settings: Settings,
    *,
    access_token: str,
    refresh_token: str,
    expires_in: int,
    csrf_token: str,
) -> None:
    common = {
        "secure": settings.secure_cookies,
        "samesite": "lax",
    }
    response.set_cookie(
        ACCESS_COOKIE,
        access_token,
        max_age=expires_in,
        path="/",
        httponly=True,
        **common,
    )
    response.set_cookie(
        REFRESH_COOKIE,
        refresh_token,
        max_age=settings.refresh_token_days * 86_400,
        path=REFRESH_COOKIE_PATH,
        httponly=True,
        **common,
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        max_age=settings.session_absolute_days * 86_400,
        path="/",
        httponly=False,
        **common,
    )


def clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        ACCESS_COOKIE, path="/", secure=settings.secure_cookies, httponly=True, samesite="lax"
    )
    response.delete_cookie(
        REFRESH_COOKIE,
        path=REFRESH_COOKIE_PATH,
        secure=settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )
    response.delete_cookie(
        CSRF_COOKIE, path="/", secure=settings.secure_cookies, httponly=False, samesite="lax"
    )
