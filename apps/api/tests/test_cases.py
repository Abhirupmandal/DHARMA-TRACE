from __future__ import annotations

import uuid
from datetime import timedelta

from conftest import PASSWORD, csrf_headers, invite_and_accept, register_org, run_alembic
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from dharma_trace.db import build_engine, utcnow
from dharma_trace.models import (
    AuditEvent,
    Case,
    CaseEvent,
    CaseEventType,
    CaseEvidenceLink,
    EvidenceCustodyHead,
    EvidenceRecord,
    Role,
    Tenant,
)
from dharma_trace.security.rbac import ROLE_PERMISSIONS, Permission
from dharma_trace.services.cases import (
    append_case_event,
    create_case,
    link_evidence,
    reconstruct_timeline,
)


def _setup_tenant(client: TestClient):
    registered = register_org(client)
    assert registered.status_code == 201, registered.text
    return (
        uuid.UUID(registered.json()["tenant"]["id"]),
        uuid.UUID(registered.json()["user"]["id"]),
    )


def _upload(client: TestClient, data: bytes, *, title: str = "Case evidence"):
    response = client.post(
        "/api/v1/evidence",
        data={"title": title, "content_type": "text/plain"},
        files={"file": ("evidence.bin", data, "text/plain")},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()["evidence"]


def _login(client: TestClient, email: str, slug: str = "alpha-workspace") -> None:
    response = client.post(
        "/api/v1/auth/login",
        json={"tenant_slug": slug, "email": email, "password": PASSWORD},
    )
    assert response.status_code == 200, response.text


def test_case_permission_matrix():
    assert ROLE_PERMISSIONS[Role.OWNER] >= {
        Permission.CASE_READ,
        Permission.CASE_MANAGE,
    }
    assert ROLE_PERMISSIONS[Role.ADMIN] >= {
        Permission.CASE_READ,
        Permission.CASE_MANAGE,
    }
    assert ROLE_PERMISSIONS[Role.ANALYST] >= {
        Permission.CASE_READ,
        Permission.CASE_MANAGE,
    }
    assert Permission.CASE_READ in ROLE_PERMISSIONS[Role.REVIEWER]
    assert Permission.CASE_MANAGE not in ROLE_PERMISSIONS[Role.REVIEWER]
    assert Permission.CASE_READ in ROLE_PERMISSIONS[Role.AUDITOR]
    assert Permission.CASE_MANAGE not in ROLE_PERMISSIONS[Role.AUDITOR]


def test_case_create_read_update_and_audit(client, db_session):
    tenant_id, user_id = _setup_tenant(client)

    created = client.post(
        "/api/v1/cases",
        json={
            "case_number": "CASE-2026-001",
            "title": "Synthetic phishing enquiry",
            "description": "Synthetic investigation for tests.",
            "classification": "confidential",
        },
        headers=csrf_headers(client),
    )
    assert created.status_code == 201, created.text
    case = created.json()
    assert case["tenant_id"] == str(tenant_id)
    assert case["case_number"] == "CASE-2026-001"
    assert case["status"] == "open"
    assert case["evidence_count"] == 0
    assert case["closed_at"] is None
    case_id = case["id"]

    duplicate = client.post(
        "/api/v1/cases",
        json={"case_number": "CASE-2026-001", "title": "Duplicate"},
        headers=csrf_headers(client),
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "case.number_taken"

    listed = client.get("/api/v1/cases")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()["items"]] == [case_id]

    updated = client.patch(
        f"/api/v1/cases/{case_id}",
        json={"title": "Updated synthetic enquiry", "status": "under_review"},
        headers=csrf_headers(client),
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["title"] == "Updated synthetic enquiry"
    assert updated.json()["status"] == "under_review"
    assert updated.json()["closed_at"] is None

    closed = client.patch(
        f"/api/v1/cases/{case_id}",
        json={"status": "closed"},
        headers=csrf_headers(client),
    )
    assert closed.status_code == 200, closed.text
    assert closed.json()["status"] == "closed"
    assert closed.json()["closed_at"] is not None

    reopened = client.patch(
        f"/api/v1/cases/{case_id}",
        json={"status": "open"},
        headers=csrf_headers(client),
    )
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "open"
    assert reopened.json()["closed_at"] is None

    empty_update = client.patch(
        f"/api/v1/cases/{case_id}", json={}, headers=csrf_headers(client)
    )
    assert empty_update.status_code == 422
    assert empty_update.json()["error"]["code"] == "request.validation_failed"

    bad_number = client.post(
        "/api/v1/cases",
        json={"case_number": " x", "title": "Bad"},
        headers=csrf_headers(client),
    )
    assert bad_number.status_code == 422

    db_session.expire_all()
    events = list(
        db_session.scalars(
            select(CaseEvent)
            .where(CaseEvent.case_id == uuid.UUID(case_id))
            .order_by(CaseEvent.occurred_at.asc(), CaseEvent.id.asc())
        )
    )
    event_types = [event.event_type.value for event in events]
    assert event_types[0] == "case_created"
    assert "case_updated" in event_types
    assert event_types.count("status_changed") == 3
    assert all(event.tenant_id == tenant_id for event in events)

    audit_actions = list(
        db_session.scalars(
            select(AuditEvent.action).where(AuditEvent.tenant_id == tenant_id)
        )
    )
    assert "case.created" in audit_actions
    assert "case.updated" in audit_actions
    assert audit_actions.count("case.status_changed") == 3

    stored = db_session.get(Case, uuid.UUID(case_id))
    assert stored is not None
    assert stored.created_by_user_id == user_id


def test_case_evidence_link_unlink_and_counts(client, db_session):
    tenant_id, _ = _setup_tenant(client)
    evidence = _upload(client, b"synthetic case-linked evidence", title="Linked original")
    other_evidence = _upload(client, b"synthetic unlinked evidence", title="Unlinked original")

    created = client.post(
        "/api/v1/cases",
        json={"case_number": "CASE-LINK-1", "title": "Link test case"},
        headers=csrf_headers(client),
    )
    assert created.status_code == 201
    case_id = created.json()["id"]

    linked = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        json={"evidence_id": evidence["id"], "note": "Relevant to the enquiry"},
        headers=csrf_headers(client),
    )
    assert linked.status_code == 201, linked.text
    body = linked.json()
    assert body["case_id"] == case_id
    assert body["evidence_id"] == evidence["id"]
    assert body["note"] == "Relevant to the enquiry"
    assert body["evidence"]["sha256_digest"] == evidence["sha256_digest"]
    assert "storage_uri" in body["evidence"]

    duplicate = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        json={"evidence_id": evidence["id"]},
        headers=csrf_headers(client),
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["error"]["code"] == "case.evidence_already_linked"

    detail = client.get(f"/api/v1/cases/{case_id}")
    assert detail.status_code == 200
    assert detail.json()["evidence_count"] == 1

    listed = client.get(f"/api/v1/cases/{case_id}/evidence")
    assert listed.status_code == 200
    assert [item["evidence_id"] for item in listed.json()["items"]] == [evidence["id"]]

    # Linking an evidence ID that does not belong to this workspace fails.
    missing = client.post(
        f"/api/v1/cases/{case_id}/evidence",
        json={"evidence_id": str(uuid.uuid4())},
        headers=csrf_headers(client),
    )
    assert missing.status_code == 404
    assert missing.json()["error"]["code"] == "evidence.not_found"

    unlinked = client.delete(
        f"/api/v1/cases/{case_id}/evidence/{evidence['id']}",
        headers=csrf_headers(client),
    )
    assert unlinked.status_code == 204
    assert client.get(f"/api/v1/cases/{case_id}").json()["evidence_count"] == 0
    assert client.get(f"/api/v1/cases/{case_id}/evidence").json()["items"] == []

    again = client.delete(
        f"/api/v1/cases/{case_id}/evidence/{evidence['id']}",
        headers=csrf_headers(client),
    )
    assert again.status_code == 404
    assert again.json()["error"]["code"] == "case.evidence_link_not_found"

    db_session.expire_all()
    events = list(
        db_session.scalars(
            select(CaseEvent)
            .where(CaseEvent.case_id == uuid.UUID(case_id))
            .order_by(CaseEvent.occurred_at.asc())
        )
    )
    linked_events = [e for e in events if e.event_type == CaseEventType.EVIDENCE_LINKED]
    assert len(linked_events) == 1
    assert linked_events[0].details["evidence_id"] == evidence["id"]
    assert linked_events[0].details["sha256_digest"] == evidence["sha256_digest"]
    unlinked_events = [e for e in events if e.event_type == CaseEventType.EVIDENCE_UNLINKED]
    assert len(unlinked_events) == 1

    # The evidence record and its custody chain are unchanged by linking.
    record = db_session.get(EvidenceRecord, uuid.UUID(other_evidence["id"]))
    assert record is not None
    assert record.original_preserved is True
    assert db_session.get(EvidenceCustodyHead, record.id) is not None


def test_case_timeline_reconstruction(client, db_session):
    tenant_id, _ = _setup_tenant(client)
    first = _upload(client, b"synthetic timeline evidence one", title="Timeline one")
    second = _upload(client, b"synthetic timeline evidence two", title="Timeline two")
    verified = client.post(
        f"/api/v1/evidence/{first['id']}/verify", headers=csrf_headers(client)
    )
    assert verified.status_code == 200

    created = client.post(
        "/api/v1/cases",
        json={"case_number": "CASE-TIMELINE-1", "title": "Timeline case"},
        headers=csrf_headers(client),
    )
    assert created.status_code == 201
    case_id = created.json()["id"]

    for evidence in (first, second):
        linked = client.post(
            f"/api/v1/cases/{case_id}/evidence",
            json={"evidence_id": evidence["id"]},
            headers=csrf_headers(client),
        )
        assert linked.status_code == 201, linked.text

    # A later verification adds a new custody event for the first evidence.
    second_verify = client.post(
        f"/api/v1/evidence/{first['id']}/verify", headers=csrf_headers(client)
    )
    assert second_verify.status_code == 200
    patched = client.patch(
        f"/api/v1/cases/{case_id}",
        json={"status": "under_review"},
        headers=csrf_headers(client),
    )
    assert patched.status_code == 200

    timeline = client.get(f"/api/v1/cases/{case_id}/timeline")
    assert timeline.status_code == 200, timeline.text
    body = timeline.json()
    assert body["case_id"] == case_id
    assert body["evidence_count"] == 2
    # created, 2 linked, status changed (status-only update emits no case_updated)
    assert body["case_event_count"] == 4
    assert body["custody_event_count"] == 4  # 3 for first, 1 for second
    assert len(body["items"]) == 8

    occurred = [item["occurred_at"] for item in body["items"]]
    assert occurred == sorted(occurred)

    sources = [item["source"] for item in body["items"]]
    assert "case" in sources and "custody" in sources
    # The earliest event is the first evidence ingest, before the case existed.
    assert body["items"][0]["source"] == "custody"
    assert body["items"][0]["event_type"] == "ingested"
    assert body["items"][0]["evidence_id"] == first["id"]
    case_types = [item["event_type"] for item in body["items"] if item["source"] == "case"]
    assert case_types[0] == "case_created"
    assert body["items"][-1]["source"] == "case"
    assert body["items"][-1]["event_type"] == "status_changed"
    assert body["items"][-1]["details"]["to_status"] == "under_review"

    custody_items = [item for item in body["items"] if item["source"] == "custody"]
    first_chain = [item for item in custody_items if item["evidence_id"] == first["id"]]
    assert [item["sequence"] for item in first_chain] == [1, 2, 3]
    assert all(len(item["event_hash"]) == 64 for item in first_chain)
    assert first_chain[0]["prev_hash"] == "0" * 64
    assert first_chain[1]["prev_hash"] == first_chain[0]["event_hash"]
    assert first_chain[1]["event_type"] == "verified"

    linked_items = [item for item in body["items"] if item["event_type"] == "evidence_linked"]
    assert {item["evidence_title"] for item in linked_items} == {"Timeline one", "Timeline two"}

    assert b"synthetic timeline evidence" not in timeline.content
    db_session.expire_all()
    assert db_session.scalar(
        select(CaseEvidenceLink.id).where(CaseEvidenceLink.case_id == uuid.UUID(case_id))
    ) is not None


def test_case_timeline_orders_out_of_order_events_on_read(client, db_session):
    tenant_id, user_id = _setup_tenant(client)
    evidence = _upload(client, b"synthetic out-of-order evidence", title="Out-of-order")
    case = create_case(
        db_session,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        case_number="CASE-ORDER-1",
        title="Ordering case",
    )
    db_session.flush()
    link_evidence(
        db_session,
        tenant_id=tenant_id,
        case_id=case.id,
        evidence_id=uuid.UUID(evidence["id"]),
        actor_user_id=user_id,
    )
    base = utcnow()
    append_case_event(
        db_session,
        tenant_id=tenant_id,
        case_id=case.id,
        event_type=CaseEventType.CASE_UPDATED,
        actor_user_id=user_id,
        occurred_at=base + timedelta(hours=2),
        details={"changed_fields": ["title"]},
    )
    append_case_event(
        db_session,
        tenant_id=tenant_id,
        case_id=case.id,
        event_type=CaseEventType.STATUS_CHANGED,
        actor_user_id=user_id,
        occurred_at=base + timedelta(hours=1),
        details={"to_status": "under_review"},
    )
    db_session.commit()

    timeline = reconstruct_timeline(db_session, tenant_id, case.id)
    occurred = [str(item["occurred_at"]) for item in timeline["items"]]
    assert occurred == sorted(occurred)
    # The manually added status change is earlier than the update despite insert order.
    case_events = [item for item in timeline["items"] if item["source"] == "case"]
    assert [item["event_type"] for item in case_events] == [
        "case_created",
        "evidence_linked",
        "status_changed",
        "case_updated",
    ]


def test_case_rbac_read_and_manage(app):
    with TestClient(app) as owner:
        _setup_tenant(owner)
        evidence = _upload(owner, b"synthetic rbac case evidence")
        created = owner.post(
            "/api/v1/cases",
            json={"case_number": "CASE-RBAC-1", "title": "RBAC case"},
            headers=csrf_headers(owner),
        )
        assert created.status_code == 201
        case_id = created.json()["id"]

        invite_and_accept(app, owner, email="analyst@example.org", role="analyst")
        invite_and_accept(app, owner, email="reviewer@example.org", role="reviewer")
        invite_and_accept(app, owner, email="auditor@example.org", role="auditor")

        with TestClient(app) as analyst:
            _login(analyst, "analyst@example.org")
            my_case = analyst.post(
                "/api/v1/cases",
                json={"case_number": "CASE-RBAC-2", "title": "Analyst case"},
                headers=csrf_headers(analyst),
            )
            assert my_case.status_code == 201, my_case.text
            linked = analyst.post(
                f"/api/v1/cases/{case_id}/evidence",
                json={"evidence_id": evidence["id"]},
                headers=csrf_headers(analyst),
            )
            assert linked.status_code == 201
            assert analyst.get(f"/api/v1/cases/{case_id}/timeline").status_code == 200
            assert analyst.get(f"/api/v1/cases/{case_id}/evidence").status_code == 200

        for email, role in (("reviewer@example.org", "reviewer"), ("auditor@example.org", "auditor")):
            with TestClient(app) as reader:
                _login(reader, email)
                assert reader.get("/api/v1/cases").status_code == 200
                assert reader.get(f"/api/v1/cases/{case_id}").status_code == 200
                assert reader.get(f"/api/v1/cases/{case_id}/evidence").status_code == 200
                assert reader.get(f"/api/v1/cases/{case_id}/timeline").status_code == 200
                denied_create = reader.post(
                    "/api/v1/cases",
                    json={"case_number": f"CASE-{role.upper()}-DENIED", "title": "Denied"},
                    headers=csrf_headers(reader),
                )
                assert denied_create.status_code == 403
                assert denied_create.json()["error"]["code"] == "authz.denied"
                denied_link = reader.post(
                    f"/api/v1/cases/{case_id}/evidence",
                    json={"evidence_id": evidence["id"]},
                    headers=csrf_headers(reader),
                )
                assert denied_link.status_code == 403
                denied_update = reader.patch(
                    f"/api/v1/cases/{case_id}",
                    json={"status": "closed"},
                    headers=csrf_headers(reader),
                )
                assert denied_update.status_code == 403


def test_case_tenant_isolation(app):
    with TestClient(app) as alpha:
        _setup_tenant(alpha)
        evidence = _upload(alpha, b"synthetic alpha case evidence")
        created = alpha.post(
            "/api/v1/cases",
            json={"case_number": "CASE-ISO-1", "title": "Alpha case"},
            headers=csrf_headers(alpha),
        )
        assert created.status_code == 201
        case_id = created.json()["id"]
        evidence_id = evidence["id"]

    with TestClient(app) as beta:
        registered = register_org(beta, slug="beta-ws", email="beta@example.org")
        assert registered.status_code == 201
        assert beta.get(f"/api/v1/cases/{case_id}").status_code == 404
        assert beta.get(f"/api/v1/cases/{case_id}/evidence").status_code == 404
        assert beta.get(f"/api/v1/cases/{case_id}/timeline").status_code == 404
        assert beta.patch(
            f"/api/v1/cases/{case_id}", json={"title": "Hijack"}, headers=csrf_headers(beta)
        ).status_code == 404

        beta_case = beta.post(
            "/api/v1/cases",
            json={"case_number": "CASE-ISO-1", "title": "Beta case with same number"},
            headers=csrf_headers(beta),
        )
        assert beta_case.status_code == 201
        beta_case_id = beta_case.json()["id"]

        cross_link = beta.post(
            f"/api/v1/cases/{beta_case_id}/evidence",
            json={"evidence_id": evidence_id},
            headers=csrf_headers(beta),
        )
        assert cross_link.status_code == 404
        assert cross_link.json()["error"]["code"] == "evidence.not_found"


def test_migration_creates_case_tables_and_downgrade_removes_them(tmp_path, monkeypatch):
    run_alembic(tmp_path, monkeypatch, "upgrade")
    engine = build_engine(f"sqlite+pysqlite:///{(tmp_path / 'migration.db').as_posix()}")
    try:
        with engine.connect() as connection:
            tables = {
                row[0]
                for row in connection.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            assert {"cases", "case_evidence_links", "case_events"} <= tables
            with Session(engine) as session:
                tenant = Tenant(slug="case-migration-ws", name="Case Migration", jurisdiction="IN")
                session.add(tenant)
                session.flush()
                case = Case(
                    tenant_id=tenant.id,
                    case_number="CASE-MIG-1",
                    title="Migration case",
                )
                session.add(case)
                session.commit()
                columns = {
                    row[1]
                    for row in connection.exec_driver_sql("PRAGMA table_info(cases)")
                }
                assert {"case_number", "status", "closed_at"} <= columns
                assert session.execute(text("SELECT count(*) FROM cases")).scalar_one() == 1
    finally:
        engine.dispose()

    run_alembic(tmp_path, monkeypatch, "downgrade")
    engine = build_engine(f"sqlite+pysqlite:///{(tmp_path / 'migration.db').as_posix()}")
    try:
        with engine.connect() as connection:
            tables = {
                row[0]
                for row in connection.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            assert "cases" not in tables
            assert "case_evidence_links" not in tables
            assert "case_events" not in tables
            assert "evidence_records" not in tables
    finally:
        engine.dispose()
