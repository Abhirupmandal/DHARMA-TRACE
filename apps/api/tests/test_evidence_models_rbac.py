from __future__ import annotations

import hashlib
import uuid

import pytest
from conftest import (
    PASSWORD,
    csrf_headers,
    invite_and_accept,
    register_org,
)
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from dharma_trace.models import (
    AuditEvent,
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceRecord,
    EvidenceStatus,
    Role,
    Tenant,
)
from dharma_trace.security.rbac import ROLE_PERMISSIONS, Permission, has_permission, permissions_for
from dharma_trace.services.custody import GENESIS_HASH, append_custody_event
from dharma_trace.services.evidence import ingest_evidence
from dharma_trace.storage.evidence_store import (
    EvidenceIntegrityError,
    LocalEncryptedEvidenceStore,
    analysis_uri_for,
    storage_uri_for,
)


def _upload(client: TestClient, data: bytes):
    return client.post(
        "/api/v1/evidence",
        data={"title": "Model test evidence", "content_type": "application/octet-stream"},
        files={"file": ("evidence.bin", data, "application/octet-stream")},
        headers=csrf_headers(client),
    )


def _login(client: TestClient, slug: str, email: str) -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": slug, "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text


def test_evidence_permission_matrix():
    evidence_permissions = {
        Permission.EVIDENCE_READ,
        Permission.EVIDENCE_INGEST,
        Permission.EVIDENCE_VERIFY,
    }
    assert ROLE_PERMISSIONS[Role.OWNER] >= evidence_permissions
    assert ROLE_PERMISSIONS[Role.ADMIN] >= evidence_permissions

    assert Permission.EVIDENCE_READ in ROLE_PERMISSIONS[Role.ANALYST]
    assert Permission.EVIDENCE_INGEST in ROLE_PERMISSIONS[Role.ANALYST]
    assert Permission.EVIDENCE_VERIFY not in ROLE_PERMISSIONS[Role.ANALYST]

    assert Permission.EVIDENCE_READ in ROLE_PERMISSIONS[Role.REVIEWER]
    assert Permission.EVIDENCE_VERIFY in ROLE_PERMISSIONS[Role.REVIEWER]
    assert Permission.EVIDENCE_INGEST not in ROLE_PERMISSIONS[Role.REVIEWER]

    assert Permission.EVIDENCE_READ in ROLE_PERMISSIONS[Role.AUDITOR]
    assert Permission.EVIDENCE_VERIFY in ROLE_PERMISSIONS[Role.AUDITOR]
    assert Permission.EVIDENCE_INGEST not in ROLE_PERMISSIONS[Role.AUDITOR]

    owner_permissions = permissions_for(Role.OWNER)
    for permission in evidence_permissions:
        assert permission.value in owner_permissions
        assert has_permission(Role.OWNER, permission)
    assert has_permission(Role.REVIEWER, Permission.EVIDENCE_VERIFY)
    assert not has_permission(Role.ANALYST, Permission.EVIDENCE_VERIFY)
    assert not has_permission(Role.AUDITOR, Permission.EVIDENCE_INGEST)


def test_evidence_route_permissions_for_admin_and_auditor(app):
    with TestClient(app) as owner:
        assert register_org(owner).status_code == 201
        invite_and_accept(
            app, owner, email="admin@example.org", role="admin", full_name="Admin User"
        )
        invite_and_accept(
            app, owner, email="auditor@example.org", role="auditor", full_name="Auditor User"
        )

        with TestClient(app) as admin:
            _login(admin, "alpha-workspace", "admin@example.org")
            uploaded = _upload(admin, b"admin ingests evidence")
            assert uploaded.status_code == 201
            evidence_id = uploaded.json()["evidence"]["id"]
            verified = admin.post(
                f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(admin)
            )
            assert verified.status_code == 200
            assert verified.json()["digest_matches"] is True

        with TestClient(app) as auditor:
            _login(auditor, "alpha-workspace", "auditor@example.org")
            assert auditor.get("/api/v1/evidence").status_code == 200
            assert auditor.get(f"/api/v1/evidence/{evidence_id}").status_code == 200
            verified = auditor.post(
                f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(auditor)
            )
            assert verified.status_code == 200
            denied = _upload(auditor, b"auditor cannot ingest")
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "authz.denied"


def _make_tenant(db_session, slug: str) -> Tenant:
    tenant = Tenant(slug=slug, name=f"{slug.title()} Workspace", jurisdiction="IN")
    db_session.add(tenant)
    db_session.flush()
    return tenant


def _record_kwargs(tenant_id: uuid.UUID, digest: str) -> dict:
    return {
        "tenant_id": tenant_id,
        "title": "Synthetic model evidence",
        "content_type": "text/plain",
        "size_bytes": 4,
        "sha256_digest": digest,
        "storage_uri": f"tenant-store://{tenant_id}/evidence/{uuid.uuid4()}",
        "storage_key_version": 1,
    }


def test_evidence_record_model_defaults_and_unique_constraint(db_session):
    tenant_a = _make_tenant(db_session, "model-alpha")
    tenant_b = _make_tenant(db_session, "model-beta")
    digest = hashlib.sha256(b"same bytes").hexdigest()

    record = EvidenceRecord(**_record_kwargs(tenant_a.id, digest), case_reference="CASE-1")
    db_session.add(record)
    db_session.flush()

    assert isinstance(record.id, uuid.UUID)
    assert record.status == EvidenceStatus.ACTIVE
    assert record.original_preserved is True
    assert record.metadata_json == {}
    assert record.case_reference == "CASE-1"
    assert record.created_at is not None
    assert record.updated_at is not None

    # Same tenant + same digest violates the unique constraint.
    duplicate = EvidenceRecord(**_record_kwargs(tenant_a.id, digest))
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    # A different tenant may store the same digest.
    tenant_a = _make_tenant(db_session, "model-alpha-2")
    tenant_b = _make_tenant(db_session, "model-beta-2")
    first = EvidenceRecord(**_record_kwargs(tenant_a.id, digest))
    second = EvidenceRecord(**_record_kwargs(tenant_b.id, digest))
    db_session.add_all([first, second])
    db_session.flush()
    assert first.id != second.id
    assert first.tenant_id != second.tenant_id


def test_evidence_custody_event_model_and_foreign_key(db_session):
    tenant = _make_tenant(db_session, "custody-alpha")
    digest = hashlib.sha256(b"custody bytes").hexdigest()
    record = EvidenceRecord(**_record_kwargs(tenant.id, digest))
    db_session.add(record)
    db_session.flush()

    event = append_custody_event(
        db_session,
        tenant_id=tenant.id,
        evidence_id=record.id,
        event_type=CustodyEventType.INGESTED,
        details={"sha256": digest},
    )
    db_session.flush()

    assert isinstance(event.id, uuid.UUID)
    assert event.sequence == 1
    assert event.prev_hash == GENESIS_HASH
    assert len(event.event_hash) == 64
    assert event.event_type == CustodyEventType.INGESTED
    assert event.occurred_at is not None
    assert event.details == {"sha256": digest}
    assert event.actor_user_id is None

    orphan = EvidenceCustodyEvent(
        tenant_id=tenant.id,
        evidence_id=uuid.uuid4(),
        sequence=1,
        event_type=CustodyEventType.VERIFIED,
        details={},
        prev_hash=GENESIS_HASH,
        event_hash=GENESIS_HASH,
    )
    db_session.add(orphan)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_storage_rejects_path_traversal_and_invalid_uris(tmp_path):
    store = LocalEncryptedEvidenceStore(root=tmp_path)
    tenant_id = uuid.uuid4()
    other_tenant = uuid.uuid4()
    evidence_id = uuid.uuid4()
    copy_id = uuid.uuid4()

    bad_original_uris = [
        f"tenant-store://{tenant_id}/evidence/../{evidence_id}",
        f"tenant-store://{tenant_id}/evidence/{evidence_id}/..",
        f"tenant-store://{tenant_id}/evidence/{evidence_id}%2F..",
        f"tenant-store://{tenant_id}/evidence/not-a-uuid",
        f"tenant-store://{other_tenant}/evidence/{evidence_id}",
        f"tenant-store://{tenant_id}/evidence\\{evidence_id}",
        "file:///etc/passwd",
    ]
    for uri in bad_original_uris:
        with pytest.raises(ValueError):
            store.get(tenant_id=tenant_id, storage_uri=uri)
        with pytest.raises(ValueError):
            store.exists(tenant_id=tenant_id, storage_uri=uri)

    bad_analysis_uris = [
        f"tenant-analysis://{tenant_id}/evidence/{evidence_id}/{copy_id}",
        f"tenant-analysis://{tenant_id}/evidence/{evidence_id}/analysis/not-a-uuid",
        f"tenant-analysis://{tenant_id}/evidence/{evidence_id}/analysis/../{copy_id}",
        f"tenant-analysis://{other_tenant}/evidence/{evidence_id}/analysis/{copy_id}",
    ]
    for uri in bad_analysis_uris:
        with pytest.raises(ValueError):
            store.get_analysis_copy(tenant_id=tenant_id, storage_uri=uri)

    original_uri = storage_uri_for(tenant_id, evidence_id)
    analysis_uri = analysis_uri_for(tenant_id, evidence_id, copy_id)
    with pytest.raises(ValueError):
        store.get_analysis_copy(tenant_id=tenant_id, storage_uri=original_uri)
    with pytest.raises(ValueError):
        store.get(tenant_id=tenant_id, storage_uri=analysis_uri)

    with pytest.raises(FileNotFoundError):
        store.get(tenant_id=tenant_id, storage_uri=original_uri)
    with pytest.raises(FileNotFoundError):
        store.get_analysis_copy(tenant_id=tenant_id, storage_uri=analysis_uri)


def test_storage_blocks_tampered_and_incomplete_objects(tmp_path):
    store = LocalEncryptedEvidenceStore(root=tmp_path)
    tenant_id = uuid.uuid4()
    evidence_id = uuid.uuid4()
    uri = store.put(
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        data=b"original encrypted payload",
    )
    path = tmp_path / str(tenant_id) / f"{evidence_id}.bin"
    manifest = path.with_name(f"{path.name}.sha256")
    assert manifest.is_file()

    path.write_bytes(b"tampered encrypted payload")
    with pytest.raises(EvidenceIntegrityError):
        store.get(tenant_id=tenant_id, storage_uri=uri)

    path.write_bytes(b"original encrypted payload")
    manifest.unlink()
    with pytest.raises(EvidenceIntegrityError):
        store.get(tenant_id=tenant_id, storage_uri=uri)
    assert store.exists(tenant_id=tenant_id, storage_uri=uri) is False

    copy_id = uuid.uuid4()
    copy_uri = store.put_analysis_copy(
        tenant_id=tenant_id,
        evidence_id=evidence_id,
        copy_id=copy_id,
        data=b"analysis payload",
    )
    copy_path = (
        tmp_path / str(tenant_id) / "analysis" / str(evidence_id) / f"{copy_id}.bin"
    )
    copy_path.write_bytes(b"tampered analysis payload")
    with pytest.raises(EvidenceIntegrityError):
        store.get_analysis_copy(tenant_id=tenant_id, storage_uri=copy_uri)


def test_provenance_fields_custody_details_and_ciphertext(client, db_session, settings, app):
    registered = register_org(client)
    assert registered.status_code == 201
    tenant_id = uuid.UUID(registered.json()["tenant"]["id"])
    user_id = uuid.UUID(registered.json()["user"]["id"])
    data = b"provenance synthetic content"
    digest = hashlib.sha256(data).hexdigest()

    record, custody = ingest_evidence(
        db_session,
        settings,
        app.state.evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=data,
        title="Provenance evidence",
        content_type="text/plain",
        case_reference="CASE-PROV-1",
        metadata={"source": "synthetic"},
    )
    db_session.commit()

    assert record.sha256_digest == digest
    assert record.size_bytes == len(data)
    assert record.original_preserved is True
    assert record.case_reference == "CASE-PROV-1"
    assert record.metadata_json == {"source": "synthetic"}
    assert record.storage_uri == f"tenant-store://{tenant_id}/evidence/{record.id}"
    assert custody.details["sha256"] == digest
    assert custody.details["size_bytes"] == len(data)
    assert custody.details["case_reference"] == "CASE-PROV-1"

    audit = list(
        db_session.scalars(
            select(AuditEvent).where(
                AuditEvent.tenant_id == tenant_id,
                AuditEvent.action == "evidence.ingested",
            )
        )
    )
    assert len(audit) == 1
    assert audit[0].details["sha256"] == digest
    assert audit[0].details["storage_uri"] == record.storage_uri
    assert audit[0].resource_id == str(record.id)

    stored = app.state.evidence_store.get(
        tenant_id=tenant_id, storage_uri=record.storage_uri
    )
    assert stored != data
    assert data not in stored


def test_verification_survives_key_rotation(client, db_session):
    registered = register_org(client)
    assert registered.status_code == 201
    data = b"evidence ingested under key version one"
    uploaded = _upload(client, data)
    assert uploaded.status_code == 201
    record = uploaded.json()["evidence"]
    assert record["storage_key_version"] == 1

    rotated = client.post(
        "/api/v1/tenants/current/keys/rotate", headers=csrf_headers(client)
    )
    assert rotated.status_code == 201
    assert rotated.json()["version"] == 2

    verified = client.post(
        f"/api/v1/evidence/{record['id']}/verify", headers=csrf_headers(client)
    )
    assert verified.status_code == 200
    assert verified.json()["digest_matches"] is True
    assert verified.json()["computed_digest"] == hashlib.sha256(data).hexdigest()

    # No overwrite or delete route exists for evidence metadata.
    for method in ("patch", "delete", "put"):
        response = getattr(client, method)(
            f"/api/v1/evidence/{record['id']}",
            headers=csrf_headers(client),
        )
        assert response.status_code in {404, 405}
