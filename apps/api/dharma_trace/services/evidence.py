from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..config import Settings
from ..db import set_tenant_context, utcnow
from ..errors import AppError
from ..models import (
    AuditOutcome,
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceRecord,
    EvidenceStatus,
    TenantKey,
)
from ..schemas import EvidenceRecordOut
from ..security.crypto import SecretBox
from ..services.audit import RequestMeta, append_audit_event
from ..services.custody import append_custody_event
from ..services.tenants import get_active_key, key_manager
from ..storage.evidence_store import EvidenceIntegrityError, EvidenceObjectStore, storage_uri_for


@dataclass(frozen=True)
class EvidenceVerification:
    evidence_id: uuid.UUID
    digest_matches: bool
    stored_digest: str
    computed_digest: str | None
    original_preserved: bool
    failure_reason: str | None
    custody_event_id: uuid.UUID
    verified_at: datetime


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _original_subject(tenant_id: uuid.UUID, evidence_id: uuid.UUID, version: int) -> str:
    return f"{tenant_id}:{evidence_id}:{version}"


def _delete_stored_object(
    store: EvidenceObjectStore, *, tenant_id: uuid.UUID, storage_uri: str
) -> None:
    """Best-effort cleanup for a failed ingest. Never masks the original error."""
    try:
        store.delete(tenant_id=tenant_id, storage_uri=storage_uri)
    except Exception:  # pragma: no cover - cleanup must not hide the real failure
        pass


def _tenant_key_for_version(db: Session, *, tenant_id: uuid.UUID, version: int) -> TenantKey:
    key_row = db.scalar(
        select(TenantKey).where(
            TenantKey.tenant_id == tenant_id, TenantKey.version == version
        )
    )
    if key_row is None:
        raise AppError(500, "tenant.key_missing", "Encryption key for this evidence is missing")
    return key_row


def _unwrap_tenant_dek(settings: Settings, key_row: TenantKey, tenant_id: uuid.UUID) -> bytes:
    try:
        return key_manager(settings).unwrap_dek(
            key_row.wrapped_dek, tenant_id=tenant_id, version=key_row.version
        )
    except ValueError as exc:
        raise AppError(500, "tenant.key_unavailable", "Unable to unwrap tenant key") from exc


def _decrypt_original(
    dek: bytes,
    ciphertext: bytes,
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
    version: int,
) -> bytes:
    return SecretBox(dek).decrypt(
        ciphertext,
        purpose="evidence",
        subject=_original_subject(tenant_id, evidence_id, version),
    )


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
    case_reference: str | None = None,
    metadata: dict | None = None,
    meta: RequestMeta | None = None,
) -> tuple[EvidenceRecord, EvidenceCustodyEvent]:
    """Ingest one evidence original.

    Computes its SHA-256 digest server-side, encrypts it with the tenant's
    active DEK, stores the ciphertext through the tenant-scoped object store,
    records metadata and appends a custody event plus an audit event. The
    original bytes are never stored in the control-plane database, and a
    client-supplied digest is never accepted.
    """

    if not data:
        raise AppError(400, "evidence.empty", "Evidence content must not be empty")
    if len(data) > settings.evidence_max_bytes:
        raise AppError(
            413,
            "evidence.too_large",
            "Evidence file exceeds the configured size limit",
            details={"max_bytes": settings.evidence_max_bytes},
        )

    set_tenant_context(db, tenant_id)
    digest = _sha256(data)

    existing_id = db.scalar(
        select(EvidenceRecord.id).where(
            EvidenceRecord.tenant_id == tenant_id,
            EvidenceRecord.sha256_digest == digest,
        )
    )
    if existing_id is not None:
        raise AppError(
            409,
            "evidence.duplicate",
            "An identical evidence original already exists for this tenant",
            details={"evidence_id": str(existing_id)},
        )

    key_row = get_active_key(db, tenant_id)
    dek = _unwrap_tenant_dek(settings, key_row, tenant_id)

    evidence_id = uuid.uuid4()
    uri = storage_uri_for(tenant_id, evidence_id)
    subject = _original_subject(tenant_id, evidence_id, key_row.version)
    ciphertext = SecretBox(dek).encrypt(data, purpose="evidence", subject=subject)

    try:
        store.put(tenant_id=tenant_id, evidence_id=evidence_id, data=ciphertext)
    except Exception as exc:
        raise AppError(500, "evidence.storage_failed", "Unable to store evidence original") from exc

    # Read back and decrypt the stored object before committing any metadata.
    # This proves the original is preserved and matches the computed digest.
    try:
        stored_ciphertext = store.get(tenant_id=tenant_id, storage_uri=uri)
        stored_plaintext = _decrypt_original(
            dek,
            stored_ciphertext,
            tenant_id=tenant_id,
            evidence_id=evidence_id,
            version=key_row.version,
        )
        if _sha256(stored_plaintext) != digest:
            raise ValueError("Stored evidence digest mismatch")
    except Exception as exc:
        _delete_stored_object(store, tenant_id=tenant_id, storage_uri=uri)
        raise AppError(
            500,
            "evidence.integrity_check_failed",
            "Stored evidence original failed integrity verification",
        ) from exc

    try:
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
            case_reference=case_reference,
            created_by_user_id=actor_user_id,
        )
        db.add(record)
        db.flush()

        custody = append_custody_event(
            db,
            tenant_id=tenant_id,
            evidence_id=evidence_id,
            event_type=CustodyEventType.INGESTED,
            actor_user_id=actor_user_id,
            details={
                "sha256": digest,
                "size_bytes": len(data),
                "content_type": content_type,
                "case_reference": case_reference,
            },
        )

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
                "case_reference": case_reference,
            },
            meta=meta or RequestMeta(),
        )
    except IntegrityError as exc:
        db.rollback()
        _delete_stored_object(store, tenant_id=tenant_id, storage_uri=uri)
        raise AppError(
            409,
            "evidence.duplicate",
            "An identical evidence original already exists for this tenant",
        ) from exc
    except Exception:
        db.rollback()
        _delete_stored_object(store, tenant_id=tenant_id, storage_uri=uri)
        raise
    return record, custody


def verify_evidence(
    db: Session,
    settings: Settings,
    store: EvidenceObjectStore,
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor_user_id: uuid.UUID | None = None,
    meta: RequestMeta | None = None,
) -> EvidenceVerification:
    """Re-read the stored original, decrypt it and recompute its SHA-256 digest.

    The verification always records a custody event and an audit event, for
    both success and failure. Failure reasons are coarse codes and never
    include file content.
    """

    set_tenant_context(db, tenant_id)
    record = get_evidence(db, tenant_id, evidence_id)

    key_row = _tenant_key_for_version(
        db, tenant_id=tenant_id, version=record.storage_key_version
    )
    dek = _unwrap_tenant_dek(settings, key_row, tenant_id)

    computed: str | None = None
    matches = False
    failure_reason: str | None = None
    if not record.original_preserved:
        failure_reason = "original_not_preserved"
    else:
        try:
            ciphertext = store.get(tenant_id=tenant_id, storage_uri=record.storage_uri)
        except FileNotFoundError:
            failure_reason = "object_missing"
        except EvidenceIntegrityError:
            failure_reason = "object_tampered"
        else:
            try:
                plaintext = _decrypt_original(
                    dek,
                    ciphertext,
                    tenant_id=tenant_id,
                    evidence_id=evidence_id,
                    version=key_row.version,
                )
            except ValueError:
                failure_reason = "decrypt_failed"
            else:
                computed = _sha256(plaintext)
                matches = computed == record.sha256_digest
                if not matches:
                    failure_reason = "digest_mismatch"

    verified_at = utcnow()
    details = {
        "digest_matches": matches,
        "failure_reason": failure_reason,
        "stored_digest": record.sha256_digest,
        "computed_digest": computed,
    }
    custody = append_custody_event(
        db,
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        event_type=CustodyEventType.VERIFIED,
        actor_user_id=actor_user_id,
        occurred_at=verified_at,
        details=details,
    )

    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="evidence.verified",
        resource_type="evidence",
        resource_id=evidence_id,
        outcome=AuditOutcome.SUCCESS if matches else AuditOutcome.FAILURE,
        actor_user_id=actor_user_id,
        details=details,
        meta=meta or RequestMeta(),
    )

    return EvidenceVerification(
        evidence_id=evidence_id,
        digest_matches=matches,
        stored_digest=record.sha256_digest,
        computed_digest=computed,
        original_preserved=record.original_preserved,
        failure_reason=failure_reason,
        custody_event_id=custody.id,
        verified_at=verified_at,
    )


def list_evidence(
    db: Session, tenant_id: uuid.UUID, *, limit: int = 50
) -> tuple[list[EvidenceRecord], bool]:
    """List tenant-scoped evidence metadata, newest first. Never returns bytes."""
    set_tenant_context(db, tenant_id)
    rows = list(
        db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.tenant_id == tenant_id)
            .order_by(EvidenceRecord.created_at.desc(), EvidenceRecord.id.desc())
            .limit(limit + 1)
        )
    )
    return rows[:limit], len(rows) > limit


def get_evidence(
    db: Session, tenant_id: uuid.UUID, evidence_id: uuid.UUID
) -> EvidenceRecord:
    """Return metadata for one tenant-scoped evidence record. Never returns bytes."""
    set_tenant_context(db, tenant_id)
    record = db.get(EvidenceRecord, evidence_id)
    if record is None or record.tenant_id != tenant_id:
        raise AppError(404, "evidence.not_found", "Evidence record not found")
    return record


def load_verified_original(
    db: Session,
    settings: Settings,
    store: EvidenceObjectStore,
    *,
    tenant_id: uuid.UUID,
    record: EvidenceRecord,
) -> bytes:
    """Decrypt one evidence original and verify it against its stored digest.

    The plaintext is returned only to the caller for the requested operation
    and is never logged. Failures raise coarse error codes without content.
    """

    if not record.original_preserved:
        raise AppError(
            409,
            "evidence.original_not_preserved",
            "Evidence original is marked as not preserved",
        )
    key_row = _tenant_key_for_version(
        db, tenant_id=tenant_id, version=record.storage_key_version
    )
    dek = _unwrap_tenant_dek(settings, key_row, tenant_id)
    try:
        ciphertext = store.get(tenant_id=tenant_id, storage_uri=record.storage_uri)
    except FileNotFoundError as exc:
        raise AppError(
            404, "evidence.object_missing", "Stored evidence original is missing"
        ) from exc
    except EvidenceIntegrityError as exc:
        raise AppError(
            409, "evidence.integrity_mismatch", "Stored evidence original failed integrity check"
        ) from exc
    try:
        plaintext = _decrypt_original(
            dek,
            ciphertext,
            tenant_id=tenant_id,
            evidence_id=record.id,
            version=key_row.version,
        )
    except ValueError as exc:
        raise AppError(
            500, "evidence.corrupt", "Stored evidence original could not be decrypted"
        ) from exc
    if _sha256(plaintext) != record.sha256_digest:
        raise AppError(
            409,
            "evidence.integrity_mismatch",
            "Stored evidence original does not match its recorded digest",
        )
    return plaintext


def create_analysis_copy(
    db: Session,
    settings: Settings,
    store: EvidenceObjectStore,
    *,
    tenant_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor_user_id: uuid.UUID | None = None,
    meta: RequestMeta | None = None,
) -> tuple[str, EvidenceCustodyEvent]:
    """Create an encrypted analysis copy in a separate namespace.

    The original is read, integrity-checked and left untouched. The copy is
    written under a distinct storage namespace and purpose so analysis tooling
    can never overwrite or alter the original evidence object.
    """

    record = get_evidence(db, tenant_id, evidence_id)
    key_row = _tenant_key_for_version(
        db, tenant_id=tenant_id, version=record.storage_key_version
    )
    dek = _unwrap_tenant_dek(settings, key_row, tenant_id)

    try:
        ciphertext = store.get(tenant_id=tenant_id, storage_uri=record.storage_uri)
    except FileNotFoundError as exc:
        raise AppError(
            404, "evidence.object_missing", "Stored evidence original is missing"
        ) from exc
    except EvidenceIntegrityError as exc:
        raise AppError(
            409, "evidence.integrity_mismatch", "Stored evidence original failed integrity check"
        ) from exc
    try:
        plaintext = _decrypt_original(
            dek,
            ciphertext,
            tenant_id=tenant_id,
            evidence_id=evidence_id,
            version=key_row.version,
        )
    except ValueError as exc:
        raise AppError(
            500, "evidence.corrupt", "Stored evidence original could not be decrypted"
        ) from exc
    if _sha256(plaintext) != record.sha256_digest:
        raise AppError(
            409,
            "evidence.integrity_mismatch",
            "Stored evidence original does not match its recorded digest",
        )

    copy_id = uuid.uuid4()
    analysis_ciphertext = SecretBox(dek).encrypt(
        plaintext,
        purpose="evidence-analysis",
        subject=f"{tenant_id}:{evidence_id}:{copy_id}:{key_row.version}",
    )
    try:
        uri = store.put_analysis_copy(
            tenant_id=tenant_id, evidence_id=evidence_id, copy_id=copy_id, data=analysis_ciphertext
        )
    except Exception as exc:
        raise AppError(
            500, "evidence.storage_failed", "Unable to store analysis copy"
        ) from exc

    custody = append_custody_event(
        db,
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        event_type=CustodyEventType.ACCESSED,
        actor_user_id=actor_user_id,
        details={
            "analysis_copy_uri": uri,
            "sha256": record.sha256_digest,
            "reason": "analysis_copy_created",
        },
    )
    append_audit_event(
        db,
        tenant_id=tenant_id,
        action="evidence.analysis_copy_created",
        resource_type="evidence",
        resource_id=evidence_id,
        actor_user_id=actor_user_id,
        details={"analysis_copy_uri": uri, "sha256": record.sha256_digest},
        meta=meta or RequestMeta(),
    )
    return uri, custody


def record_to_out(record: EvidenceRecord) -> EvidenceRecordOut:
    return EvidenceRecordOut.model_validate(record)
