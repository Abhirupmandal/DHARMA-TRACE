from __future__ import annotations

import hashlib
import json
import uuid

import pytest
from conftest import PASSWORD, build_test_settings, csrf_headers, invite_and_accept, register_org
from fastapi.testclient import TestClient
from sqlalchemy import select

from dharma_trace.config import Settings
from dharma_trace.db import Base
from dharma_trace.errors import AppError
from dharma_trace.main import create_app
from dharma_trace.models import EvidenceCustodyEvent, EvidenceRecord, TenantKey
from dharma_trace.security.crypto import SecretBox
from dharma_trace.services.evidence import (
    create_analysis_copy,
    ingest_evidence,
    verify_evidence,
)
from dharma_trace.services.tenants import key_manager


def _upload(client: TestClient, data: bytes, **extra: str):
    form = {"title": "Synthetic evidence", "content_type": "application/octet-stream"}
    form.update({key: value for key, value in extra.items() if value is not None})
    return client.post(
        "/api/v1/evidence",
        data=form,
        files={"file": ("evidence.bin", data, "application/octet-stream")},
        headers=csrf_headers(client),
    )


def _login(client: TestClient, slug: str, email: str) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": slug, "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text


def _register(client: TestClient, **kwargs):
    response = register_org(client, **kwargs)
    assert response.status_code == 201, response.text
    return (
        uuid.UUID(response.json()["tenant"]["id"]),
        uuid.UUID(response.json()["user"]["id"]),
    )


def test_api_ingest_and_verify_evidence(client, db_session, settings, app):
    tenant_id, _ = _register(client)
    data = b"SYNTHETIC-EVIDENCE-CONTENT-001"
    response = _upload(
        client,
        data,
        case_reference="CASE-2026-001",
        metadata=json.dumps({"source": "synthetic"}),
        sha256_digest="0" * 64,  # client-supplied digest must be ignored
    )
    assert response.status_code == 201, response.text
    body = response.json()
    record = body["evidence"]
    expected_digest = hashlib.sha256(data).hexdigest()
    assert record["sha256_digest"] == expected_digest
    assert record["size_bytes"] == len(data)
    assert record["case_reference"] == "CASE-2026-001"
    assert record["metadata"] == {"source": "synthetic"}
    assert record["original_preserved"] is True
    assert record["tenant_id"] == str(tenant_id)
    assert body["custody_event_id"]
    # File contents and raw bytes are never returned by the API.
    assert data.decode() not in response.text
    assert "content" not in record

    evidence_id = record["id"]
    verify = client.post(
        f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(client)
    )
    assert verify.status_code == 200, verify.text
    verify_body = verify.json()
    assert verify_body["digest_matches"] is True
    assert verify_body["stored_digest"] == expected_digest
    assert verify_body["computed_digest"] == expected_digest
    assert verify_body["failure_reason"] is None
    assert verify_body["original_preserved"] is True
    assert verify_body["verified_at"]
    assert verify_body["custody_event_id"]

    listed = client.get("/api/v1/evidence")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()["items"]] == [evidence_id]
    assert data.decode() not in listed.text

    single = client.get(f"/api/v1/evidence/{evidence_id}")
    assert single.status_code == 200
    assert single.json()["id"] == evidence_id
    assert data.decode() not in single.text

    custody_events = list(
        db_session.scalars(
            select(EvidenceCustodyEvent)
            .where(EvidenceCustodyEvent.evidence_id == uuid.UUID(evidence_id))
            .order_by(EvidenceCustodyEvent.occurred_at.asc())
        )
    )
    assert [event.event_type.value for event in custody_events] == ["ingested", "verified"]
    assert custody_events[1].details["digest_matches"] is True
    assert custody_events[1].occurred_at is not None

    audit_actions = [event["action"] for event in client.get("/api/v1/audit-events").json()["items"]]
    assert "evidence.ingested" in audit_actions
    assert "evidence.verified" in audit_actions


def test_tampered_evidence_detected(client, db_session, settings, app):
    tenant_id, _ = _register(client)
    data = b"original synthetic evidence"
    response = _upload(client, data)
    assert response.status_code == 201
    record = response.json()["evidence"]
    evidence_id = uuid.UUID(record["id"])

    store = app.state.evidence_store
    path = store._root / str(tenant_id) / f"{evidence_id}.bin"
    path.write_bytes(b"raw tampered bytes that break the manifest")

    verify = client.post(
        f"/api/v1/evidence/{record['id']}/verify", headers=csrf_headers(client)
    )
    assert verify.status_code == 200
    body = verify.json()
    assert body["digest_matches"] is False
    assert body["failure_reason"] == "object_tampered"
    assert body["stored_digest"] == hashlib.sha256(data).hexdigest()
    assert body["computed_digest"] is None

    events = client.get("/api/v1/audit-events", params={"action": "evidence.verified"}).json()[
        "items"
    ]
    assert events[0]["outcome"] == "failure"
    assert events[0]["details"]["failure_reason"] == "object_tampered"


def test_plaintext_digest_mismatch_detected(client, db_session, settings, app, monkeypatch):
    tenant_id, _ = _register(client)
    data = b"original synthetic evidence"
    response = _upload(client, data)
    assert response.status_code == 201
    record = response.json()["evidence"]
    evidence_id = uuid.UUID(record["id"])

    key = db_session.scalar(
        select(TenantKey).where(
            TenantKey.tenant_id == tenant_id,
            TenantKey.version == record["storage_key_version"],
        )
    )
    assert key is not None
    dek = key_manager(settings).unwrap_dek(
        key.wrapped_dek, tenant_id=tenant_id, version=key.version
    )
    tampered = b"TAMPERED content that decrypts cleanly"
    ciphertext = SecretBox(dek).encrypt(
        tampered,
        purpose="evidence",
        subject=f"{tenant_id}:{evidence_id}:{key.version}",
    )

    class _BypassManifestStore:
        def __init__(self, real_store, payload):
            self._real_store = real_store
            self._payload = payload

        def get(self, *, tenant_id, storage_uri):
            return self._payload

        def __getattr__(self, name):
            return getattr(self._real_store, name)

    monkeypatch.setattr(
        app.state,
        "evidence_store",
        _BypassManifestStore(app.state.evidence_store, ciphertext),
    )
    verify = client.post(
        f"/api/v1/evidence/{record['id']}/verify", headers=csrf_headers(client)
    )
    assert verify.status_code == 200
    body = verify.json()
    assert body["digest_matches"] is False
    assert body["failure_reason"] == "digest_mismatch"
    assert body["stored_digest"] == hashlib.sha256(data).hexdigest()
    assert body["computed_digest"] == hashlib.sha256(tampered).hexdigest()
    assert tampered.decode() not in verify.text


def test_missing_and_corrupted_evidence_detected(client, db_session, settings, app):
    tenant_id, _ = _register(client)
    store = app.state.evidence_store

    first = _upload(client, b"first original")
    assert first.status_code == 201
    first_record = first.json()["evidence"]
    first_id = uuid.UUID(first_record["id"])
    (store._root / str(tenant_id) / f"{first_id}.bin").unlink()
    missing = client.post(
        f"/api/v1/evidence/{first_record['id']}/verify", headers=csrf_headers(client)
    )
    assert missing.status_code == 200
    assert missing.json()["digest_matches"] is False
    assert missing.json()["failure_reason"] == "object_missing"
    assert missing.json()["computed_digest"] is None

    second = _upload(client, b"second original")
    assert second.status_code == 201
    second_record = second.json()["evidence"]
    second_id = uuid.UUID(second_record["id"])
    second_path = store._root / str(tenant_id) / f"{second_id}.bin"
    garbage = b"not-valid-ciphertext"
    second_path.write_bytes(garbage)
    tampered = client.post(
        f"/api/v1/evidence/{second_record['id']}/verify", headers=csrf_headers(client)
    )
    assert tampered.status_code == 200
    assert tampered.json()["digest_matches"] is False
    assert tampered.json()["failure_reason"] == "object_tampered"
    assert tampered.json()["computed_digest"] is None

    # Ciphertext whose manifest matches still fails authenticated decryption.
    second_path.with_name(f"{second_path.name}.sha256").write_text(
        hashlib.sha256(garbage).hexdigest(), encoding="ascii"
    )
    corrupted = client.post(
        f"/api/v1/evidence/{second_record['id']}/verify", headers=csrf_headers(client)
    )
    assert corrupted.status_code == 200
    assert corrupted.json()["digest_matches"] is False
    assert corrupted.json()["failure_reason"] == "decrypt_failed"
    assert corrupted.json()["computed_digest"] is None


def test_wrong_tenant_access_is_denied(app):
    with TestClient(app) as alpha:
        _register(alpha)
        upload = _upload(alpha, b"alpha confidential synthetic evidence")
        assert upload.status_code == 201
        evidence_id = upload.json()["evidence"]["id"]

    with TestClient(app) as beta:
        _register(beta, slug="beta-ws", email="beta@example.org")
        assert beta.get(f"/api/v1/evidence/{evidence_id}").status_code == 404
        cross_verify = beta.post(
            f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(beta)
        )
        assert cross_verify.status_code == 404
        assert beta.get("/api/v1/evidence").json()["items"] == []


def test_evidence_permissions_enforced(app):
    with TestClient(app) as owner:
        _register(owner)
        upload = _upload(owner, b"owner evidence for permissions")
        assert upload.status_code == 201
        evidence_id = upload.json()["evidence"]["id"]

        invite_and_accept(app, owner, email="analyst@example.org", role="analyst")
        invite_and_accept(app, owner, email="reviewer@example.org", role="reviewer")

        with TestClient(app) as analyst:
            _login(analyst, "alpha-workspace", "analyst@example.org")
            assert analyst.get("/api/v1/evidence").status_code == 200
            allowed_ingest = _upload(analyst, b"analyst ingested evidence")
            assert allowed_ingest.status_code == 201
            denied_verify = analyst.post(
                f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(analyst)
            )
            assert denied_verify.status_code == 403
            assert denied_verify.json()["error"]["code"] == "authz.denied"

        with TestClient(app) as reviewer:
            _login(reviewer, "alpha-workspace", "reviewer@example.org")
            assert reviewer.get("/api/v1/evidence").status_code == 200
            denied_upload = _upload(reviewer, b"reviewer cannot ingest")
            assert denied_upload.status_code == 403
            allowed_verify = reviewer.post(
                f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(reviewer)
            )
            assert allowed_verify.status_code == 200
            assert allowed_verify.json()["digest_matches"] is True


def test_duplicate_evidence_and_original_not_overwritten(client, app):
    tenant_id, _ = _register(client)
    data = b"duplicate detection evidence"
    first = _upload(client, data)
    assert first.status_code == 201
    record = first.json()["evidence"]
    store = app.state.evidence_store
    path = store._root / str(tenant_id) / f"{record['id']}.bin"
    before = path.read_bytes()

    duplicate = _upload(client, data)
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "evidence.duplicate"
    assert path.read_bytes() == before
    assert len(list((store._root / str(tenant_id)).glob("*.bin"))) == 1

    with pytest.raises(FileExistsError):
        store.put(
            tenant_id=tenant_id,
            evidence_id=uuid.UUID(record["id"]),
            data=b"attempted overwrite",
        )
    assert path.read_bytes() == before


def test_oversized_upload_rejected(tmp_path):
    settings: Settings = build_test_settings(tmp_path).model_copy(
        update={"evidence_max_bytes": 64}
    )
    application = create_app(settings)
    Base.metadata.create_all(application.state.engine)
    try:
        with TestClient(application) as client:
            _register(client)
            too_big = _upload(client, b"a" * 65)
            assert too_big.status_code == 413
            assert too_big.json()["error"]["code"] == "evidence.too_large"
            at_limit = _upload(client, b"b" * 64)
            assert at_limit.status_code == 201
    finally:
        application.state.engine.dispose()


class _FailingStore:
    def put(self, **_kwargs):
        raise OSError("disk full")

    def get(self, **_kwargs):
        raise AssertionError("should not read")

    def exists(self, **_kwargs):
        return False

    def delete(self, **_kwargs):
        return None

    def put_analysis_copy(self, **_kwargs):
        raise OSError("disk full")

    def get_analysis_copy(self, **_kwargs):
        raise AssertionError("should not read")

    def exists_analysis_copy(self, **_kwargs):
        return False


class _CorruptOnReadStore:
    def __init__(self):
        self.deleted = []

    def put(self, *, tenant_id, evidence_id, data):
        return f"tenant-store://{tenant_id}/evidence/{evidence_id}"

    def get(self, **_kwargs):
        return b"corrupted after write"

    def exists(self, **_kwargs):
        return False

    def delete(self, *, tenant_id, storage_uri):
        self.deleted.append(storage_uri)

    def put_analysis_copy(self, **_kwargs):
        raise OSError("unused")

    def get_analysis_copy(self, **_kwargs):
        raise OSError("unused")

    def exists_analysis_copy(self, **_kwargs):
        return False


def test_ingest_rolls_back_when_readback_fails(client, db_session, settings):
    tenant_id, user_id = _register(client)
    store = _CorruptOnReadStore()
    with pytest.raises(AppError) as exc_info:
        ingest_evidence(
            db_session,
            settings,
            store,
            tenant_id=tenant_id,
            actor_user_id=user_id,
            data=b"readback failure content",
            title="Readback failure",
            content_type="text/plain",
        )
    assert exc_info.value.code == "evidence.integrity_check_failed"
    assert len(store.deleted) == 1
    db_session.expire_all()
    assert (
        db_session.scalar(
            select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_id)
        )
        is None
    )


def test_storage_failure_leaves_no_evidence_record(client, db_session, settings):
    tenant_id, user_id = _register(client)
    with pytest.raises(AppError) as exc_info:
        ingest_evidence(
            db_session,
            settings,
            _FailingStore(),
            tenant_id=tenant_id,
            actor_user_id=user_id,
            data=b"synthetic content for failure",
            title="Fails to store",
            content_type="text/plain",
        )
    assert exc_info.value.code == "evidence.storage_failed"
    db_session.expire_all()
    assert (
        db_session.scalar(
            select(EvidenceRecord).where(EvidenceRecord.tenant_id == tenant_id)
        )
        is None
    )
    assert (
        db_session.scalar(
            select(EvidenceCustodyEvent).where(EvidenceCustodyEvent.tenant_id == tenant_id)
        )
        is None
    )


def test_original_preservation_and_analysis_copy_separation(
    client, db_session, settings, app
):
    tenant_id, user_id = _register(client)
    data = b"original evidence for analysis copy"
    store = app.state.evidence_store
    record, _ = ingest_evidence(
        db_session,
        settings,
        store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=data,
        title="Original",
        content_type="text/plain",
    )
    db_session.commit()
    original_path = store._root / str(tenant_id) / f"{record.id}.bin"
    original_bytes = original_path.read_bytes()

    copy_uri, custody = create_analysis_copy(
        db_session,
        settings,
        store,
        tenant_id=tenant_id,
        evidence_id=record.id,
        actor_user_id=user_id,
    )
    db_session.commit()

    assert copy_uri.startswith("tenant-analysis://")
    assert original_path.read_bytes() == original_bytes
    assert store.exists(tenant_id=tenant_id, storage_uri=record.storage_uri) is True
    copy_id = copy_uri.rsplit("/", 1)[1]
    analysis_path = store._root / str(tenant_id) / "analysis" / str(record.id) / f"{copy_id}.bin"
    assert analysis_path.is_file()
    assert analysis_path.read_bytes() != original_bytes
    assert store.get_analysis_copy(tenant_id=tenant_id, storage_uri=copy_uri) == (
        analysis_path.read_bytes()
    )
    with pytest.raises(ValueError):
        store.get_analysis_copy(tenant_id=uuid.uuid4(), storage_uri=copy_uri)

    result = verify_evidence(
        db_session, settings, store, tenant_id=tenant_id, evidence_id=record.id
    )
    assert result.digest_matches is True
    db_session.refresh(record)
    assert record.original_preserved is True
    assert record.sha256_digest == hashlib.sha256(data).hexdigest()
    assert custody.event_type.value == "accessed"

    actions = [
        event["action"]
        for event in client.get("/api/v1/audit-events").json()["items"]
    ]
    assert "evidence.analysis_copy_created" in actions


def test_invalid_upload_inputs_rejected(client):
    _register(client)

    empty = _upload(client, b"")
    assert empty.status_code == 400
    assert empty.json()["error"]["code"] == "evidence.empty"

    bad_metadata = _upload(client, b"metadata test", metadata="not-json")
    assert bad_metadata.status_code == 400
    assert bad_metadata.json()["error"]["code"] == "evidence.invalid_metadata"
