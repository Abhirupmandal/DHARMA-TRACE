from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import __version__
from .api import middleware
from .api.rate_limit import build_rate_limiter
from .api.routers import (
    alerts,
    audit,
    auth,
    cases,
    checkpoints,
    evidence,
    health,
    members,
    tenants,
)
from .config import Settings, get_settings
from .db import build_engine, build_session_factory
from .errors import AppError
from .storage.checkpoint_store import FileCheckpointStore
from .storage.evidence_store import LocalEncryptedEvidenceStore

logger = logging.getLogger("dharma_trace")


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))

    engine = build_engine(settings.database_url)
    session_factory = build_session_factory(engine)
    limiter = build_rate_limiter(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        limiter.close()
        engine.dispose()

    prefix = settings.api_v1_prefix.rstrip("/")
    app = FastAPI(
        title="DHARMA TRACE API",
        description=(
            "Phase 1 control plane: identity, MFA, RBAC, tenant isolation, "
            "per-tenant key wrapping and tamper-evident audit."
        ),
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url=f"{prefix}/openapi.json",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.rate_limiter = limiter
    app.state.evidence_store = LocalEncryptedEvidenceStore(settings.evidence_storage_root)
    app.state.checkpoint_store = FileCheckpointStore(settings.checkpoint_storage_root)

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_hosts)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-CSRF-Token", "X-Request-ID"],
        expose_headers=[
            "X-Request-ID",
            "Content-Disposition",
            "X-Package-SHA256",
            "X-Evidence-SHA256",
        ],
        max_age=600,
    )
    middleware.register_middleware(app, settings)

    app.include_router(health.router)
    app.include_router(auth.router, prefix=prefix)
    app.include_router(tenants.router, prefix=prefix)
    app.include_router(members.router, prefix=prefix)
    app.include_router(audit.router, prefix=prefix)
    app.include_router(checkpoints.router, prefix=prefix)
    app.include_router(alerts.router, prefix=prefix)
    app.include_router(evidence.router, prefix=prefix)
    app.include_router(cases.router, prefix=prefix)

    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=middleware.error_payload(exc.code, exc.message, _request_id(request), exc.details),
            headers=exc.headers,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            {
                "field": ".".join(str(part) for part in error.get("loc", ()) if part != "body"),
                "message": error.get("msg", "Invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content=middleware.error_payload(
                "request.validation_failed",
                "Some fields are missing or invalid.",
                _request_id(request),
                details,
            ),
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        messages = {
            404: ("http.not_found", "Resource not found."),
            405: ("http.method_not_allowed", "Method not allowed."),
        }
        code, message = messages.get(exc.status_code, ("http.error", "Request could not be completed."))
        return JSONResponse(
            status_code=exc.status_code,
            content=middleware.error_payload(code, message, _request_id(request)),
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(IntegrityError)
    async def handle_integrity_error(request: Request, _exc: IntegrityError) -> JSONResponse:
        logger.warning("integrity_conflict request_id=%s", _request_id(request))
        return JSONResponse(
            status_code=409,
            content=middleware.error_payload(
                "resource.conflict",
                "The request conflicts with an existing record.",
                _request_id(request),
            ),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled_error request_id=%s", _request_id(request), exc_info=exc)
        return JSONResponse(
            status_code=500,
            content=middleware.error_payload(
                "server.error", "An unexpected error occurred.", _request_id(request)
            ),
        )

    return app

