from __future__ import annotations

import hashlib
import uuid

import pytest
from conftest import register_org
from sqlalchemy import select

from dharma_trace.errors import AppError
from dharma_trace.models import EvidenceCustodyEvent, EvidenceRecord
from dharma_trace.services.evidence import ingest_evidence, verify_evidence
from dharma_trace.storage.evidence_store import LocalEncryptedEvidenceStore


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def evidence_store(tmp_path):
    return LocalEncryptedEvidenceStore(root=tmp_path)


def _setup_tenant(client, db_session):
    reg = register_org(client)
    assert reg.status_code == 201
    tenant_id = uuid.UUID(reg.json()["tenant"]["id"])
    user_id = uuid.UUID(reg.json()["user"]["id"])
    return tenant_id, user_id


def test_evidence_ingest_and_verify(client, db_session, settings, evidence_store):
    tenant_id, user_id = _setup_tenant(client, db_session)

    data = b"Hello, this is synthetic evidence content for testing."
    title = "Test evidence document"

    record, custody = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=data,
        title=title,
        content_type="text/plain",
    )
    db_session.commit()

    assert record.sha256_digest == _sha256(data)
    assert record.original_preserved is True
    assert record.status.value == "active"
    assert record.size_bytes == len(data)
    assert record.title == title

    assert custody.event_type.value == "ingested"
    assert custody.evidence_id == record.id

    result = verify_evidence(
        db_session, settings, evidence_store, tenant_id=tenant_id, evidence_id=record.id
    )
    assert result.digest_matches is True
    assert result.failure_reason is None
    assert result.stored_digest == _sha256(data)
    assert result.computed_digest == _sha256(data)
    assert result.original_preserved is True


def test_evidence_empty_data_raises(client, db_session, settings, evidence_store):
    tenant_id, user_id = _setup_tenant(client, db_session)

    with pytest.raises(AppError) as exc_info:
        ingest_evidence(
            db_session,
            settings,
            evidence_store,
            tenant_id=tenant_id,
            actor_user_id=user_id,
            data=b"",
            title="Empty",
            content_type="text/plain",
        )
    assert exc_info.value.code == "evidence.empty"


def test_evidence_storage_tenant_isolation(tmp_path):
    store = LocalEncryptedEvidenceStore(root=tmp_path)
    tenant_a = uuid.uuid4()
    tenant_b = uuid.uuid4()
    evidence_id = uuid.uuid4()
    data = b"tenant-a-only"

    uri = store.put(tenant_id=tenant_a, evidence_id=evidence_id, data=data)
    assert store.exists(tenant_id=tenant_a, storage_uri=uri)

    with pytest.raises(ValueError):
        store.get(tenant_id=tenant_b, storage_uri=uri)

    with pytest.raises(ValueError):
        store.exists(tenant_id=tenant_b, storage_uri=uri)

    with pytest.raises(ValueError):
        store.delete(tenant_id=tenant_b, storage_uri=uri)

    assert store.get(tenant_id=tenant_a, storage_uri=uri) == data


def test_evidence_storage_uri_validation(tmp_path):
    store = LocalEncryptedEvidenceStore(root=tmp_path)
    tenant_id = uuid.uuid4()
    other_tenant = uuid.uuid4()
    evidence_id = uuid.uuid4()

    bad_uri = f"tenant-store://{other_tenant}/evidence/{evidence_id}"

    with pytest.raises(ValueError):
        store.get(tenant_id=tenant_id, storage_uri=bad_uri)

    with pytest.raises(ValueError):
        store.exists(tenant_id=tenant_id, storage_uri=bad_uri)


def test_evidence_duplicate_digest_rejected(client, db_session, settings, evidence_store):
    tenant_id, user_id = _setup_tenant(client, db_session)

    data = b"Duplicate content"
    ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=data,
        title="First",
        content_type="text/plain",
    )
    db_session.commit()

    with pytest.raises(AppError) as exc_info:
        ingest_evidence(
            db_session,
            settings,
            evidence_store,
            tenant_id=tenant_id,
            actor_user_id=user_id,
            data=data,
            title="Second",
            content_type="text/plain",
        )
    assert exc_info.value.code == "evidence.duplicate"
    db_session.rollback()


def test_evidence_tenant_isolation_db(client, db_session, settings, evidence_store):
    reg_a = register_org(client, slug="alpha-ws", email="alpha@example.org")
    assert reg_a.status_code == 201
    tenant_a = uuid.UUID(reg_a.json()["tenant"]["id"])
    user_a = uuid.UUID(reg_a.json()["user"]["id"])

    data_a = b"Alpha-only evidence"
    record_a, _ = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_a,
        actor_user_id=user_a,
        data=data_a,
        title="Alpha evidence",
        content_type="text/plain",
    )
    db_session.commit()

    reg_b = register_org(client, slug="beta-ws", email="beta@example.org")
    assert reg_b.status_code == 201
    tenant_b = uuid.UUID(reg_b.json()["tenant"]["id"])
    user_b = uuid.UUID(reg_b.json()["user"]["id"])

    data_b = b"Beta-only evidence"
    record_b, _ = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_b,
        actor_user_id=user_b,
        data=data_b,
        title="Beta evidence",
        content_type="text/plain",
    )
    db_session.commit()

    from dharma_trace.db import set_tenant_context

    set_tenant_context(db_session, tenant_a)
    a_records = list(
        db_session.scalars(select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_a))
    )
    assert len(a_records) == 1
    assert a_records[0].id == record_a.id

    set_tenant_context(db_session, tenant_b)
    b_records = list(
        db_session.scalars(select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_b))
    )
    assert len(b_records) == 1
    assert b_records[0].id == record_b.id

    with pytest.raises(AppError):
        verify_evidence(
            db_session, settings, evidence_store, tenant_id=tenant_b, evidence_id=record_a.id
        )


def test_evidence_custody_event_recorded(client, db_session, settings, evidence_store):
    tenant_id, user_id = _setup_tenant(client, db_session)

    data = b"Custody event test"
    record, _ = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=data,
        title="Custody test",
        content_type="text/plain",
    )
    db_session.commit()

    row = db_session.scalar(
        select(EvidenceCustodyEvent).where(EvidenceCustodyEvent.evidence_id == record.id)
    )
    assert row is not None
    assert row.event_type.value == "ingested"
    assert row.tenant_id == tenant_id
    assert row.actor_user_id == user_id
    assert row.details["sha256"] == _sha256(data)


def test_evidence_sha256_integrity_after_reencryption(
    client, db_session, settings, evidence_store
):
    tenant_id, user_id = _setup_tenant(client, db_session)

    original = b"Integrity verification test data " + b"x" * 1000
    expected_digest = _sha256(original)

    record, _ = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=original,
        title="Integrity test",
        content_type="text/plain",
    )
    db_session.commit()

    assert record.sha256_digest == expected_digest

    result = verify_evidence(
        db_session, settings, evidence_store, tenant_id=tenant_id, evidence_id=record.id
    )
    assert result.digest_matches is True
    assert result.stored_digest == expected_digest
    assert result.computed_digest == expected_digest


def test_verify_detects_original_not_preserved(client, db_session, settings, evidence_store):
    tenant_id, user_id = _setup_tenant(client, db_session)
    record, _ = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=b"original preservation flag test",
        title="Preservation flag",
        content_type="text/plain",
    )
    db_session.commit()
    record.original_preserved = False
    db_session.commit()

    result = verify_evidence(
        db_session, settings, evidence_store, tenant_id=tenant_id, evidence_id=record.id
    )
    assert result.digest_matches is False
    assert result.failure_reason == "original_not_preserved"
    assert result.computed_digest is None
    assert result.original_preserved is False


def test_evidence_verify_nonexistent_returns_404(client, db_session, settings, evidence_store):
    tenant_id, _ = _setup_tenant(client, db_session)

    with pytest.raises(AppError) as exc_info:
        verify_evidence(
            db_session,
            settings,
            evidence_store,
            tenant_id=tenant_id,
            evidence_id=uuid.uuid4(),
        )
    assert exc_info.value.code == "evidence.not_found"


def test_evidence_storage_put_returns_uri(tmp_path):
    store = LocalEncryptedEvidenceStore(root=tmp_path)
    tenant_id = uuid.uuid4()
    evidence_id = uuid.uuid4()
    data = b"test data"

    uri = store.put(tenant_id=tenant_id, evidence_id=evidence_id, data=data)
    assert uri == f"tenant-store://{tenant_id}/evidence/{evidence_id}"
    assert store.get(tenant_id=tenant_id, storage_uri=uri) == data
    assert store.exists(tenant_id=tenant_id, storage_uri=uri) is True

    store.delete(tenant_id=tenant_id, storage_uri=uri)
    assert store.exists(tenant_id=tenant_id, storage_uri=uri) is False


def test_evidence_storage_delete_nonexistent_is_noop(tmp_path):
    store = LocalEncryptedEvidenceStore(root=tmp_path)
    tenant_id = uuid.uuid4()
    evidence_id = uuid.uuid4()
    uri = f"tenant-store://{tenant_id}/evidence/{evidence_id}"
    store.delete(tenant_id=tenant_id, storage_uri=uri)
