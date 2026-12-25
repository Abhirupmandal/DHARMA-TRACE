from __future__ import annotations

import base64
import json
import uuid

import pytest
from conftest import (
    MFA_MASTER_KEY,
    MFA_SECRET_KEY,
    PASSWORD,
    csrf_headers,
    invite_and_accept,
    register_org,
)
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import delete, select

from dharma_trace.config import Settings
from dharma_trace.models import (
    AuditEvent,
    AuditHead,
    EvidenceCustodyEvent,
    EvidenceCustodyHead,
    EvidenceRecord,
)
from dharma_trace.services.audit import GENESIS_HASH, compute_event_hash
from dharma_trace.services.checkpoints import compute_checkpoint_hash
from dharma_trace.services.custody import compute_custody_event_hash


def _upload(client: TestClient, data: bytes) -> dict:
    response = client.post(
        "/api/v1/evidence",
        data={"title": "Checkpoint evidence", "content_type": "application/octet-stream"},
        files={"file": ("evidence.bin", data, "application/octet-stream")},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()["evidence"]


def test_signed_checkpoints_created_listed_and_verified(client, tmp_path):
    assert register_org(client).status_code == 201
    tenant_id = uuid.UUID(client.get("/api/v1/auth/me").json()["tenant"]["id"])
    evidence = _upload(client, b"synthetic checkpoint evidence content")

    created = client.post("/api/v1/checkpoints", headers=csrf_headers(client))
    assert created.status_code == 201, created.text
    first = created.json()
    assert first["version"] == 1
    assert first["sequence"] == 1
    assert first["tenant_id"] == str(tenant_id)
    assert first["previous_checkpoint_hash"] is None
    assert first["audit"]["sequence"] == 3
    assert first["custody_evidence_count"] == 1
    assert first["custody_heads"][0]["evidence_id"] == evidence["id"]
    assert first["custody_heads"][0]["sequence"] == 1
    assert len(first["checkpoint_hash"]) == 64
    assert len(first["signature"]) == 64
    assert first["signing_key_id"] == "checkpoint-hmac-sha256-v1"

    # The checkpoint file lives outside the database, under the checkpoint root.
    files = list((tmp_path / "checkpoints" / str(tenant_id)).glob("*.json"))
    assert len(files) == 1
    assert files[0].name.startswith("00000001-")
    stored = json.loads(files[0].read_text(encoding="utf-8"))
    assert stored["checkpoint_hash"] == first["checkpoint_hash"]

    # Checkpoint creation is audited after the snapshot it anchors.
    audit = client.get("/api/v1/audit-events").json()["items"]
    assert audit[0]["action"] == "integrity.checkpoint_created"
    assert audit[0]["details"]["checkpoint_hash"] == first["checkpoint_hash"]

    verified_evidence = client.post(
        f"/api/v1/evidence/{evidence['id']}/verify", headers=csrf_headers(client)
    )
    assert verified_evidence.status_code == 200

    second = client.post("/api/v1/checkpoints", headers=csrf_headers(client))
    assert second.status_code == 201, second.text
    second_body = second.json()
    assert second_body["sequence"] == 2
    assert second_body["previous_checkpoint_hash"] == first["checkpoint_hash"]
    # Evidence verification added an audit event after the first checkpoint.
    assert second_body["audit"]["sequence"] == 5
    assert second_body["custody_heads"][0]["sequence"] == 2

    listed = client.get("/api/v1/checkpoints")
    assert listed.status_code == 200
    assert [item["sequence"] for item in listed.json()["items"]] == [1, 2]

    verified = client.get("/api/v1/checkpoints/verify")
    assert verified.status_code == 200, verified.text
    result = verified.json()
    assert result["valid"] is True
    assert result["checkpoint_count"] == 2
    assert result["latest_checkpoint_sequence"] == 2
    assert result["latest_checkpoint_hash"] == second_body["checkpoint_hash"]
    assert result["issues"] == []


def test_checkpoint_detects_consistent_audit_rewrite(client, db_session):
    assert register_org(client).status_code == 201
    _upload(client, b"synthetic audit rewrite evidence")
    created = client.post("/api/v1/checkpoints", headers=csrf_headers(client))
    assert created.status_code == 201, created.text
    tenant_id = uuid.UUID(created.json()["tenant_id"])

    # Simulate a database administrator rewriting the whole audit chain and
    # recomputing every hash and the head, so the chain alone still verifies.
    events = list(
        db_session.scalars(
            select(AuditEvent)
            .where(AuditEvent.tenant_id == tenant_id)
            .order_by(AuditEvent.sequence.asc())
        )
    )
    previous_hash = GENESIS_HASH
    for event in events:
        if event.sequence == 1:
            event.details = {"rewritten": True}
        event.prev_hash = previous_hash
        event.event_hash = compute_event_hash(
            tenant_id=event.tenant_id,
            sequence=event.sequence,
            occurred_at=event.occurred_at,
            actor_user_id=event.actor_user_id,
            actor_type=event.actor_type,
            action=event.action,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            outcome=event.outcome,
            ip_address=event.ip_address,
            user_agent=event.user_agent,
            request_id=event.request_id,
            details=event.details,
            prev_hash=event.prev_hash,
        )
        previous_hash = event.event_hash
    head = db_session.get(AuditHead, tenant_id)
    assert head is not None
    head.last_sequence = events[-1].sequence
    head.last_hash = previous_hash
    db_session.commit()

    assert client.get("/api/v1/audit-events/verify").json()["valid"] is True
    result = client.get("/api/v1/checkpoints/verify").json()
    assert result["valid"] is False
    assert "audit_history_rewritten" in {issue["code"] for issue in result["issues"]}


def test_checkpoint_detects_consistent_custody_rewrite(client, db_session):
    assert register_org(client).status_code == 201
    evidence = _upload(client, b"synthetic custody rewrite evidence")
    evidence_id = uuid.UUID(evidence["id"])
    tenant_id = uuid.UUID(evidence["tenant_id"])
    verified = client.post(
        f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(client)
    )
    assert verified.status_code == 200
    created = client.post("/api/v1/checkpoints", headers=csrf_headers(client))
    assert created.status_code == 201, created.text
    assert created.json()["custody_heads"][0]["sequence"] == 2

    # One more custody event after the checkpoint, then rewrite the whole chain.
    assert (
        client.post(
            f"/api/v1/evidence/{evidence_id}/verify", headers=csrf_headers(client)
        ).status_code
        == 200
    )
    events = list(
        db_session.scalars(
            select(EvidenceCustodyEvent)
            .where(EvidenceCustodyEvent.evidence_id == evidence_id)
            .order_by(EvidenceCustodyEvent.sequence.asc())
        )
    )
    previous_hash = GENESIS_HASH
    for event in events:
        if event.sequence == 2:
            event.details = {"rewritten": True}
        event.prev_hash = previous_hash
        event.event_hash = compute_custody_event_hash(
            tenant_id=tenant_id,
            evidence_id=evidence_id,
            sequence=event.sequence,
            occurred_at=event.occurred_at,
            event_type=event.event_type,
            actor_user_id=event.actor_user_id,
            details=event.details,
            prev_hash=event.prev_hash,
        )
        previous_hash = event.event_hash
    head = db_session.get(EvidenceCustodyHead, evidence_id)
    assert head is not None
    head.last_sequence = events[-1].sequence
    head.last_hash = previous_hash
    db_session.commit()

    assert client.get(f"/api/v1/evidence/{evidence_id}/custody/verify").json()["valid"] is True
    result = client.get("/api/v1/checkpoints/verify").json()
    assert result["valid"] is False
    codes = {issue["code"] for issue in result["issues"]}
    assert "custody_history_rewritten" in codes
    assert all(
        str(issue["evidence_id"]) == str(evidence_id)
        for issue in result["issues"]
        if issue["evidence_id"] is not None
    )


def test_checkpoint_detects_file_tamper_and_deleted_evidence(client, db_session, tmp_path):
    assert register_org(client).status_code == 201
    evidence = _upload(client, b"synthetic checkpoint tamper evidence")
    created = client.post("/api/v1/checkpoints", headers=csrf_headers(client))
    assert created.status_code == 201, created.text
    tenant_id = uuid.UUID(created.json()["tenant_id"])
    evidence_id = uuid.UUID(evidence["id"])

    path = next((tmp_path / "checkpoints" / str(tenant_id)).glob("*.json"))
    original = path.read_text(encoding="utf-8")
    document = json.loads(original)
    document["audit"]["hash"] = "f" * 64
    path.write_text(json.dumps(document), encoding="utf-8")

    tampered = client.get("/api/v1/checkpoints/verify").json()
    assert tampered["valid"] is False
    tampered_codes = {issue["code"] for issue in tampered["issues"]}
    assert "hash_mismatch" in tampered_codes

    # Recomputing the document hash without the signing key is not enough.
    document["checkpoint_hash"] = compute_checkpoint_hash(document)
    path.write_text(json.dumps(document), encoding="utf-8")
    forged = client.get("/api/v1/checkpoints/verify").json()
    assert forged["valid"] is False
    forged_codes = {issue["code"] for issue in forged["issues"]}
    assert "signature_invalid" in forged_codes
    assert "hash_mismatch" not in forged_codes

    path.write_text(original, encoding="utf-8")
    assert client.get("/api/v1/checkpoints/verify").json()["valid"] is True

    # A database administrator deletes the evidence record and its custody rows.
    db_session.execute(
        delete(EvidenceCustodyEvent).where(EvidenceCustodyEvent.evidence_id == evidence_id)
    )
    db_session.execute(
        delete(EvidenceCustodyHead).where(EvidenceCustodyHead.evidence_id == evidence_id)
    )
    db_session.execute(delete(EvidenceRecord).where(EvidenceRecord.id == evidence_id))
    db_session.commit()

    deleted = client.get("/api/v1/checkpoints/verify").json()
    assert deleted["valid"] is False
    missing = [issue for issue in deleted["issues"] if issue["code"] == "evidence_missing"]
    assert len(missing) == 1
    assert missing[0]["evidence_id"] == str(evidence_id)


def test_checkpoint_tenant_isolation_and_empty_state(app):
    with TestClient(app) as alpha:
        assert register_org(alpha).status_code == 201
        created = alpha.post("/api/v1/checkpoints", headers=csrf_headers(alpha))
        assert created.status_code == 201, created.text
        assert alpha.get("/api/v1/checkpoints/verify").json()["valid"] is True

    with TestClient(app) as beta:
        assert register_org(beta, slug="beta-ws", email="beta@example.org").status_code == 201
        assert beta.get("/api/v1/checkpoints").json()["items"] == []
        result = beta.get("/api/v1/checkpoints/verify").json()
        assert result["valid"] is False
        assert result["checkpoint_count"] == 0
        assert result["latest_checkpoint_sequence"] is None
        assert [issue["code"] for issue in result["issues"]] == ["no_checkpoints"]


def test_checkpoint_api_rbac(app):
    with TestClient(app) as owner:
        assert register_org(owner).status_code == 201
        invite_and_accept(app, owner, email="auditor@example.org", role="auditor")
        invite_and_accept(app, owner, email="analyst@example.org", role="analyst")

        with TestClient(app) as analyst:
            login = analyst.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "alpha-workspace",
                    "email": "analyst@example.org",
                    "password": PASSWORD,
                },
            )
            assert login.status_code == 200, login.text
            assert (
                analyst.post("/api/v1/checkpoints", headers=csrf_headers(analyst)).status_code
                == 403
            )
            assert analyst.get("/api/v1/checkpoints").status_code == 403
            assert analyst.get("/api/v1/checkpoints/verify").status_code == 403

        with TestClient(app) as auditor:
            login = auditor.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "alpha-workspace",
                    "email": "auditor@example.org",
                    "password": PASSWORD,
                },
            )
            assert login.status_code == 200, login.text
            created = auditor.post("/api/v1/checkpoints", headers=csrf_headers(auditor))
            assert created.status_code == 201, created.text
            listed = auditor.get("/api/v1/checkpoints")
            assert listed.status_code == 200
            assert [item["sequence"] for item in listed.json()["items"]] == [1]
            verified = auditor.get("/api/v1/checkpoints/verify")
            assert verified.status_code == 200, verified.text
            assert verified.json()["valid"] is True


def test_checkpoint_signing_key_configuration(settings):
    derived = settings.checkpoint_key_bytes
    assert len(derived) == 32
    assert derived != settings.master_key_bytes

    explicit_key = base64.b64encode(b"c" * 32).decode("ascii")
    base = {
        "environment": "test",
        "jwt_secret": "test-jwt-secret-that-is-longer-than-thirty-two-characters",
        "master_key": MFA_MASTER_KEY,
        "mfa_key": MFA_SECRET_KEY,
    }
    configured = Settings(**base, checkpoint_key=explicit_key)
    assert configured.checkpoint_key_bytes == b"c" * 32

    with pytest.raises(ValidationError):
        Settings(**base, checkpoint_key="not-base64")
