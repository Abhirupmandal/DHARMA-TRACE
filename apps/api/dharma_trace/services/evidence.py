from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context
from ..errors import AppError
from ..models import (
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceRecord,
    EvidenceStatus,
    TenantKey,
)
from ..schemas import EvidenceRecordOut, EvidenceVerifyResponse
from ..security.crypto import SecretBox
from ..services.audit import RequestMeta, append_audit_event
from ..services.tenants import get_active_key, key_manager
from ..storage.evidence_store import EvidenceObjectStore, storage_uri_for


@dataclass(frozen=True)
class IngestedEvidence:
    evidence_id: uuid.UUID
    sha256_digest: str
    size_bytes: int
    storage_uri: str
    key_version: int


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ingest_evidence(
    db: Session,
    settings: Settings,
    store: EvidenceObjectStore,
    *,
    tenant_id: uuid.UUID,
    actor_user_id: uuid.UUID | None,
    data: bytes,
    title: str,
    content_type: str,
    handling_classification: str | None = None,
    metadata: dict | None = None,
    meta: RequestMeta | None = None,
) -> tuple[EvidenceRecord, EvidenceCustodyEvent]:
    """Ingest one evidence original.

    Computes its SHA-256 digest, encrypts it with the tenant's active DEK,
    stores the ciphertext through the tenant-scoped object store, records
    metadata and appends a custody event plus an audit event. The original
    bytes are never stored in the control-plane database.
    """

    if not data:
        raise AppError(400, "evidence.empty", "Evidence content must not be empty")

    set_tenant_context(db, tenant_id)
    key_row = get_active_key(db, tenant_id)
    manager = key_manager(settings)
    dek = manager.unwrap_dek(key_row.wrapped_dek, tenant_id=tenant_id, version=key_row.version)

    digest = _sha256(data)
    evidence_id = uuid.uuid4()
    uri = storage_uri_for(tenant_id, evidence_id)

    cipher = SecretBox(dek)
    ciphertext = cipher.encrypt(
        data, purpose="evidence", subject=f"{tenant_id}:{evidence_id}:{key_row.version}"
    )

    try:
        store.put(tenant_id=tenant_id, evidence_id=evidence_id, data=ciphertext)
    except Exception as exc:  # pragma: no cover - storage failures are fatal
        raise AppError(500, "evidence.storage_failed", "Unable to store evidence original") from exc

    record = EvidenceRecord(
        id=evidence_id,
        tenant_id=tenant_id,
        title=title,
        content_type=content_type,
        size_bytes=len(data),
        sha256_digest=digest,
        storage_uri=uri,
        storage_key_version=key_row.version,
        original_preserved=True,
        status=EvidenceStatus.ACTIVE,
        metadata_json=metadata or {},
        handling_classification=handling_classification,
        created_by_user_id=actor_user_id,
    )
    db.add(record)
    db.flush()

    custody = EvidenceCustodyEvent(
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        event_type=CustodyEventType.INGESTED,
        actor_user_id=actor_user_id,
        details={"sha256": digest, "size_bytes": len(data), "content_type": content_type},
    )
    db.add(custody)
    db.flush()

    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="evidence.ingested",
        resource_type="evidence",
        resource_id=evidence_id,
        actor_user_id=actor_user_id,
        details={
            "title": title,
            "content_type": content_type,
            "sha256": digest,
            "size_bytes": len(data),
            "storage_uri": uri,
            "key_version": key_row.version,
        },
        meta=meta or RequestMeta(),
    )
    return record, custody


def verify_evidence(
    db: Session,
    settings: Settings,
    store: EvidenceObjectStore,
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
) -> tuple[bool, str, str]:
    """Re-read the stored original and recompute its SHA-256 digest."""

    set_tenant_context(db, tenant_id)
    record = db.get(EvidenceRecord, evidence_id)
    if record is None or record.tenant_id != tenant_id:
        raise AppError(404, "evidence.not_found", "Evidence record not found")

    key_row = db.scalar(
        select(TenantKey).where(
            TenantKey.tenant_id == tenant_id, TenantKey.version == record.storage_key_version
        )
    )
    if key_row is None:
        raise AppError(500, "tenant.key_missing", "Encryption key for this evidence is missing")

    manager = key_manager(settings)
    dek = manager.unwrap_dek(key_row.wrapped_dek, tenant_id=tenant_id, version=key_row.version)
    ciphertext = store.get(tenant_id=tenant_id, storage_uri=record.storage_uri)
    plaintext = SecretBox(dek).decrypt(
        ciphertext, purpose="evidence", subject=f"{tenant_id}:{evidence_id}:{key_row.version}"
    )
    computed = _sha256(plaintext)
    return computed == record.sha256_digest, record.sha256_digest, computed


def record_to_out(record: EvidenceRecord) -> EvidenceRecordOut:
    return EvidenceRecordOut.model_validate(record)


def verify_response(evidence_id: uuid.UUID, matches: bool, stored: str, computed: str, preserved: bool):

    return EvidenceVerifyResponse(
        evidence_id=evidence_id,
        digest_matches=matches,
        stored_digest=stored,
        computed_digest=computed,
        original_preserved=preserved,
    )