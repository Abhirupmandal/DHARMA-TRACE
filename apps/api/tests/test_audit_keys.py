from __future__ import annotations

import uuid

import pytest
from conftest import csrf_headers, register_org
from sqlalchemy import select

from dharma_trace.models import AuditEvent, TenantKey
from dharma_trace.security.crypto import EnvelopeKeyManager, SecretBox


def test_audit_chain_verifies_and_detects_tampering(client, db_session):
    assert register_org(client).status_code == 201

    listed = client.get("/api/v1/audit-events")
    assert listed.status_code == 200
    events = listed.json()["items"]
    assert len(events) == 2
    assert [event["sequence"] for event in events] == [2, 1]
    assert events[0]["action"] == "auth.registration_completed"
    assert events[1]["action"] == "tenant.provisioned"

    verified = client.get("/api/v1/audit-events/verify")
    assert verified.status_code == 200
    assert verified.json()["valid"] is True
    assert verified.json()["checked_events"] == 2

    stored = db_session.scalar(select(AuditEvent).order_by(AuditEvent.sequence.asc()).limit(1))
    assert stored is not None
    tampered_sequence = stored.sequence
    stored.details = {"tampered": True}
    db_session.commit()

    after_tamper = client.get("/api/v1/audit-events/verify")
    assert after_tamper.status_code == 200
    result = after_tamper.json()
    assert result["valid"] is False
    assert result["first_invalid_sequence"] == tampered_sequence

    no_mutation_route = client.patch(
        "/api/v1/audit-events", json={"details": {}}, headers=csrf_headers(client)
    )
    assert no_mutation_route.status_code in {404, 405}


def test_audit_pagination_filters_and_chain_growth(client):
    assert register_org(client).status_code == 201
    invitation = client.post(
        "/api/v1/members/invitations",
        json={"email": "meera.nair@example.org", "role": "auditor"},
        headers=csrf_headers(client),
    )
    assert invitation.status_code == 201

    page_one = client.get("/api/v1/audit-events", params={"limit": 1})
    assert page_one.status_code == 200
    body = page_one.json()
    assert len(body["items"]) == 1
    assert body["has_more"] is True
    cursor = body["items"][0]["sequence"]

    page_two = client.get("/api/v1/audit-events", params={"limit": 10, "before_sequence": cursor})
    assert page_two.status_code == 200
    assert page_two.json()["has_more"] is False
    assert all(item["sequence"] < cursor for item in page_two.json()["items"])

    filtered = client.get("/api/v1/audit-events", params={"action": "member.invited"})
    assert [item["action"] for item in filtered.json()["items"]] == ["member.invited"]

    verified = client.get("/api/v1/audit-events/verify").json()
    assert verified["valid"] is True
    assert verified["checked_events"] == 3


def test_per_tenant_dek_wrapping_rotation_and_aad_binding(client, db_session, settings):
    assert register_org(client).status_code == 201
    tenant_id = uuid.UUID(client.get("/api/v1/auth/me").json()["tenant"]["id"])
    manager = EnvelopeKeyManager(settings.master_key_bytes)

    first = db_session.scalar(
        select(TenantKey).where(TenantKey.tenant_id == tenant_id, TenantKey.version == 1)
    )
    assert first is not None
    assert first.status == "active"
    dek_v1 = manager.unwrap_dek(first.wrapped_dek, tenant_id=tenant_id, version=1)
    assert len(dek_v1) == 32
    assert dek_v1 != first.wrapped_dek

    with pytest.raises(ValueError):
        manager.unwrap_dek(first.wrapped_dek, tenant_id=uuid.uuid4(), version=1)
    with pytest.raises(ValueError):
        manager.unwrap_dek(first.wrapped_dek, tenant_id=tenant_id, version=2)

    rotated = client.post("/api/v1/tenants/current/keys/rotate", headers=csrf_headers(client))
    assert rotated.status_code == 201, rotated.text
    assert rotated.json()["version"] == 2
    assert rotated.json()["status"] == "active"

    db_session.expire_all()
    keys = list(
        db_session.scalars(
            select(TenantKey).where(TenantKey.tenant_id == tenant_id).order_by(TenantKey.version.asc())
        )
    )
    assert [(key.version, key.status) for key in keys] == [(1, "retired"), (2, "active")]
    assert keys[0].retired_at is not None
    dek_v2 = manager.unwrap_dek(keys[1].wrapped_dek, tenant_id=tenant_id, version=2)
    assert len(dek_v2) == 32
    assert dek_v2 != dek_v1
    assert manager.unwrap_dek(keys[0].wrapped_dek, tenant_id=tenant_id, version=1) == dek_v1

    listed = client.get("/api/v1/tenants/current/keys").json()
    assert [item["version"] for item in listed] == [2, 1]


def test_secret_box_binds_ciphertext_to_subject(settings):
    box = SecretBox(settings.mfa_key_bytes)
    sealed = box.encrypt(b"top-secret", purpose="mfa-seed", subject="user-a")
    assert box.decrypt(sealed, purpose="mfa-seed", subject="user-a") == b"top-secret"
    with pytest.raises(ValueError):
        box.decrypt(sealed, purpose="mfa-seed", subject="user-b")
    with pytest.raises(ValueError):
        SecretBox(settings.master_key_bytes).decrypt(sealed, purpose="mfa-seed", subject="user-a")
