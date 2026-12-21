from __future__ import annotations

from fastapi import APIRouter, Depends, Response
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from ... import __version__
from ...schemas import HealthResponse
from ..deps import get_db

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", response_model=HealthResponse)
def live() -> HealthResponse:
    return HealthResponse(status="ok", service="dharma-trace-api", version=__version__)


@router.get("/ready", response_model=HealthResponse, responses={503: {"model": HealthResponse}})
def ready(response: Response, db: Session = Depends(get_db)) -> HealthResponse:
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        response.status_code = 503
        return HealthResponse(
            status="degraded",
            service="dharma-trace-api",
            version=__version__,
            checks={"database": "unavailable"},
        )
    return HealthResponse(
        status="ok",
        service="dharma-trace-api",
        version=__version__,
        checks={"database": "ok"},
    )
