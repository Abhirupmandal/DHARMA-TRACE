from __future__ import annotations

import hmac
import re
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ..config import Settings
from .deps import ACCESS_COOKIE, CSRF_COOKIE, CSRF_HEADER, REFRESH_COOKIE

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


def error_payload(
    code: str, message: str, request_id: str | None, details: Any = None
) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if details is not None:
        error["details"] = details
    return {"error": error, "request_id": request_id}


def _request_id(request: Request) -> str:
    supplied = request.headers.get("x-request-id", "")
    if _REQUEST_ID_PATTERN.match(supplied):
        return supplied
    return uuid.uuid4().hex


def _csrf_exempt_paths(prefix: str) -> frozenset[str]:
    return frozenset(
        {
            f"{prefix}/auth/login",
            f"{prefix}/auth/register-organization",
            f"{prefix}/auth/mfa/verify",
            f"{prefix}/auth/accept-invitation",
        }
    )


def register_middleware(app: FastAPI, settings: Settings) -> None:
    csrf_exempt = _csrf_exempt_paths(settings.api_v1_prefix.rstrip("/"))

    @app.middleware("http")
    async def security_guard(request: Request, call_next):  # type: ignore[no-untyped-def]
        request_id = _request_id(request)
        request.state.request_id = request_id
        response = None
        path = request.url.path.rstrip("/") or "/"

        if request.method not in SAFE_METHODS:
            origin = request.headers.get("origin")
            if origin and origin not in settings.cors_origins:
                response = JSONResponse(
                    status_code=403,
                    content=error_payload(
                        "security.origin_denied", "Request origin is not allowed.", request_id
                    ),
                )
            else:
                raw_length = request.headers.get("content-length")
                if raw_length is not None:
                    request_limit = settings.max_request_bytes
                    evidence_path = f"{settings.api_v1_prefix.rstrip('/')}/evidence"
                    if request.method == "POST" and path == evidence_path:
                        # Allow multipart overhead on top of the evidence file limit.
                        request_limit = max(
                            request_limit, settings.evidence_max_bytes + 65_536
                        )
                    try:
                        length = int(raw_length)
                    except ValueError:
                        length = request_limit + 1
                    if length > request_limit:
                        response = JSONResponse(
                            status_code=413,
                            content=error_payload(
                                "request.too_large", "Request body is too large.", request_id
                            ),
                        )

        if response is None and request.method not in SAFE_METHODS and path not in csrf_exempt:
            has_bearer = request.headers.get("authorization", "").lower().startswith("bearer ")
            has_cookie_session = bool(
                request.cookies.get(ACCESS_COOKIE) or request.cookies.get(REFRESH_COOKIE)
            )
            if has_cookie_session and not has_bearer:
                cookie_token = request.cookies.get(CSRF_COOKIE) or ""
                header_token = request.headers.get(CSRF_HEADER) or ""
                if (
                    not cookie_token
                    or not header_token
                    or not hmac.compare_digest(cookie_token, header_token)
                ):
                    response = JSONResponse(
                        status_code=403,
                        content=error_payload(
                            "security.csrf_failed",
                            "The request could not be verified. Reload and try again.",
                            request_id,
                        ),
                    )

        if response is None:
            response = await call_next(request)

        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cross-Origin-Resource-Policy"] = "same-site"
        response.headers["Cache-Control"] = "no-store"
        if settings.environment == "production" or settings.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response
