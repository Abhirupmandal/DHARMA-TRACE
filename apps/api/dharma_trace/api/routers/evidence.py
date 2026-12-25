from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile, status
from fastapi.responses import Response
from pydantic import ValidationError
from sqlalchemy.orm import Session

from ...config import Settings
from ...errors import AppError
from ...schemas import (
    CustodyEventOut,
    CustodyListResponse,
    CustodyVerifyResponse,
    EvidenceExportRequest,
    EvidenceIngestRequest,
    EvidenceIngestResponse,
    EvidenceListResponse,
    EvidenceRecordOut,
    EvidenceVerifyResponse,
)
from ...security.rbac import Permission
from ...services import custody as custody_service
from ...services import evidence as evidence_service
from ...services import exports as export_service
from ...services.audit import RequestMeta
from ...services.tenants import Principal
from ...storage.evidence_store import EvidenceObjectStore
from ..deps import get_app_settings, get_db, get_meta, rate_limit, require_permission

router = APIRouter(prefix="/evidence", tags=["evidence"])


def get_evidence_store(request: Request) -> EvidenceObjectStore:
    return request.app.state.evidence_store


def _parse_metadata(raw: str | None) -> dict:
    if raw is None or raw.strip() == "":
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise AppError(
            400, "evidence.invalid_metadata", "metadata must be a JSON object"
        ) from exc
    if not isinstance(value, dict):
        raise AppError(400, "evidence.invalid_metadata", "metadata must be a JSON object")
    return value


def _build_ingest_request(
    *,
    title: str,
    content_type: str,
    handling_classification: str | None,
    case_reference: str | None,
    metadata: str | None,
) -> EvidenceIngestRequest:
    try:
        return EvidenceIngestRequest(
            title=title,
            content_type=content_type,
            handling_classification=handling_classification or None,
            case_reference=case_reference or None,
            metadata=_parse_metadata(metadata),
        )
    except ValidationError as exc:
        details = [
            {
                "field": ".".join(str(part) for part in error.get("loc", ())),
                "message": error.get("msg", "Invalid value"),
                "type": error.get("type", "value_error"),
            }
            for error in exc.errors()
        ]
        raise AppError(
            422,
            "request.validation_failed",
            "Some fields are missing or invalid.",
            details=details,
        ) from exc


@router.post(
    "",
    response_model=EvidenceIngestResponse,
    status_code=status.HTTP_201_CREATED,
)
async def ingest_evidence(
    file: UploadFile = File(...),
    title: str = Form(...),
    content_type: str = Form(...),
    handling_classification: str | None = Form(default=None),
    case_reference: str | None = Form(default=None),
    metadata: str | None = Form(default=None),
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_INGEST)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
    store: EvidenceObjectStore = Depends(get_evidence_store),
) -> EvidenceIngestResponse:
    payload = _build_ingest_request(
        title=title,
        content_type=content_type,
        handling_classification=handling_classification,
        case_reference=case_reference,
        metadata=metadata,
    )
    limit = settings.evidence_max_bytes
    try:
        data = await file.read(limit + 1)
    finally:
        await file.close()
    if len(data) > limit:
        raise AppError(
            413,
            "evidence.too_large",
            "Evidence file exceeds the configured size limit",
            details={"max_bytes": limit},
        )
    record, custody = evidence_service.ingest_evidence(
        db,
        settings,
        store,
        tenant_id=principal.tenant.id,
        actor_user_id=principal.user.id,
        data=data,
        title=payload.title,
        content_type=payload.content_type,
        handling_classification=payload.handling_classification,
        case_reference=payload.case_reference,
        metadata=payload.metadata,
        meta=meta,
    )
    db.commit()
    return EvidenceIngestResponse(
        evidence=evidence_service.record_to_out(record),
        custody_event_id=custody.id,
    )


@router.get("", response_model=EvidenceListResponse)
def list_evidence(
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_READ)),
    db: Session = Depends(get_db),
) -> EvidenceListResponse:
    records, has_more = evidence_service.list_evidence(db, principal.tenant.id, limit=limit)
    return EvidenceListResponse(
        items=[evidence_service.record_to_out(record) for record in records],
        has_more=has_more,
    )


@router.get("/{evidence_id}", response_model=EvidenceRecordOut)
def get_evidence(
    evidence_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_READ)),
    db: Session = Depends(get_db),
) -> EvidenceRecordOut:
    record = evidence_service.get_evidence(db, principal.tenant.id, evidence_id)
    return evidence_service.record_to_out(record)


@router.post("/{evidence_id}/verify", response_model=EvidenceVerifyResponse)
def verify_evidence(
    evidence_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
    store: EvidenceObjectStore = Depends(get_evidence_store),
) -> EvidenceVerifyResponse:
    result = evidence_service.verify_evidence(
        db,
        settings,
        store,
        tenant_id=principal.tenant.id,
        evidence_id=evidence_id,
        actor_user_id=principal.user.id,
        meta=meta,
    )
    db.commit()
    return EvidenceVerifyResponse.model_validate(result)


@router.post(
    "/{evidence_id}/export",
    dependencies=[Depends(rate_limit("evidence-export-ip", 20, 300))],
    responses={200: {"content": {"application/zip": {}}}},
)
def export_evidence(
    evidence_id: uuid.UUID,
    payload: EvidenceExportRequest,
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_EXPORT)),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
    meta: RequestMeta = Depends(get_meta),
    store: EvidenceObjectStore = Depends(get_evidence_store),
) -> Response:
    package = export_service.export_evidence(
        db,
        settings,
        store,
        tenant_id=principal.tenant.id,
        evidence_id=evidence_id,
        actor=principal.user,
        password=payload.password,
        mfa_code=payload.mfa_code,
        reason=payload.reason,
        meta=meta,
    )
    db.commit()
    return Response(
        content=package.package_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{package.file_name}"',
            "X-Package-SHA256": package.package_hash,
            "X-Evidence-SHA256": package.sha256_digest,
        },
    )


@router.get("/{evidence_id}/custody", response_model=CustodyListResponse)
def list_custody_events(
    evidence_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_READ)),
    db: Session = Depends(get_db),
) -> CustodyListResponse:
    events = custody_service.list_custody_events(db, principal.tenant.id, evidence_id)
    return CustodyListResponse(
        items=[CustodyEventOut.model_validate(event) for event in events]
    )


@router.get(
    "/{evidence_id}/custody/verify",
    response_model=CustodyVerifyResponse,
    dependencies=[Depends(rate_limit("custody-verify-ip", 60, 300))],
)
def verify_custody_chain(
    evidence_id: uuid.UUID,
    principal: Principal = Depends(require_permission(Permission.EVIDENCE_VERIFY)),
    db: Session = Depends(get_db),
) -> CustodyVerifyResponse:
    return CustodyVerifyResponse.model_validate(
        custody_service.verify_custody_chain(db, principal.tenant.id, evidence_id)
    )
