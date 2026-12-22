from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest
from alembic.config import Config
from conftest import MFA_MASTER_KEY, MFA_SECRET_KEY, PASSWORD, csrf_headers, invite_and_accept, register_org
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, update
from sqlalchemy.exc import DatabaseError
from sqlalchemy.orm import Session

from alembic import command
from dharma_trace.config import get_settings
from dharma_trace.db import build_engine
from dharma_trace.models import (
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceCustodyHead,
    EvidenceRecord,
    Tenant,
)
from dharma_trace.services.custody import (
    GENESIS_HASH,
    append_custody_event,
    compute_custody_event_hash,
    list_custody_events,
    verify_custody_chain,
)
from dharma_trace.services.evidence import create_analysis_copy, ingest_evidence, verify_evidence
from dharma_trace.storage.evidence_store import LocalEncryptedEvidenceStore


@pytest.fixture
def evidence_store(tmp_path):
    return LocalEncryptedEvidenceStore(root=tmp_path)


def _setup_tenant(client):
    registered = register_org(client)
    assert registered.status_code == 201, registered.text
    return (
        uuid.UUID(registered.json()["tenant"]["id"]),
        uuid.UUID(registered.json()["user"]["id"]),
    )


def _upload(client: TestClient, data: bytes):
    response = client.post(
        "/api/v1/evidence",
        data={"title": "Custody chain evidence", "content_type": "application/octet-stream"},
        files={"file": ("evidence.bin", data, "application/octet-stream")},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return response.json()["evidence"]


def test_custody_events_are_hash_chained(client, db_session, settings, evidence_store):
    tenant_id, user_id = _setup_tenant(client)
    record, ingested = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=b"synthetic custody chain content",
        title="Custody chain",
        content_type="text/plain",
    )
    db_session.commit()
    verification = verify_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        evidence_id=record.id,
        actor_user_id=user_id,
    )
    db_session.commit()
    _, accessed = create_analysis_copy(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        evidence_id=record.id,
        actor_user_id=user_id,
    )
    db_session.commit()

    events = list_custody_events(db_session, tenant_id, record.id)
    assert [event.id for event in events] == [ingested.id, verification.custody_event_id, accessed.id]
    assert [event.sequence for event in events] == [1, 2, 3]
    assert events[0].prev_hash == GENESIS_HASH
    assert events[1].prev_hash == events[0].event_hash
    assert events[2].prev_hash == events[1].event_hash

    for event in events:
        expected = compute_custody_event_hash(
            tenant_id=event.tenant_id,
            evidence_id=event.evidence_id,
            sequence=event.sequence,
            occurred_at=event.occurred_at,
            event_type=event.event_type,
            actor_user_id=event.actor_user_id,
            details=event.details,
            prev_hash=event.prev_hash,
        )
        assert event.event_hash == expected

    head = db_session.get(EvidenceCustodyHead, record.id)
    assert head is not None
    assert head.last_sequence == 3
    assert head.last_hash == events[-1].event_hash

    result = verify_custody_chain(db_session, tenant_id, record.id)
    assert result == {
        "valid": True,
        "checked_events": 3,
        "first_invalid_sequence": None,
        "head_sequence": 3,
        "computed_last_hash": events[-1].event_hash,
    }


def test_custody_chain_detects_tampered_event(client, db_session, settings, evidence_store):
    tenant_id, user_id = _setup_tenant(client)
    record, _ = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=b"tamper detection custody content",
        title="Tamper custody",
        content_type="text/plain",
    )
    verify_evidence(
        db_session, settings, evidence_store, tenant_id=tenant_id, evidence_id=record.id
    )
    db_session.commit()

    first = db_session.scalar(
        select(EvidenceCustodyEvent)
        .where(EvidenceCustodyEvent.evidence_id == record.id)
        .order_by(EvidenceCustodyEvent.sequence.asc())
    )
    assert first is not None
    first.details = {"tampered": True}
    db_session.commit()

    result = verify_custody_chain(db_session, tenant_id, record.id)
    assert result["valid"] is False
    assert result["first_invalid_sequence"] == 1
    assert result["checked_events"] == 0
    assert result["head_sequence"] == 2


def test_custody_chain_detects_deleted_tail_and_head_mismatch(
    client, db_session, settings, evidence_store
):
    tenant_id, user_id = _setup_tenant(client)
    record, _ = ingest_evidence(
        db_session,
        settings,
        evidence_store,
        tenant_id=tenant_id,
        actor_user_id=user_id,
        data=b"deleted tail custody content",
        title="Tail custody",
        content_type="text/plain",
    )
    verify_evidence(
        db_session, settings, evidence_store, tenant_id=tenant_id, evidence_id=record.id
    )
    db_session.commit()

    db_session.execute(
        delete(EvidenceCustodyEvent).where(
            EvidenceCustodyEvent.evidence_id == record.id,
            EvidenceCustodyEvent.sequence == 2,
        )
    )
    db_session.commit()

    result = verify_custody_chain(db_session, tenant_id, record.id)
    assert result["valid"] is False
    assert result["first_invalid_sequence"] == 2
    assert result["checked_events"] == 1
    assert result["head_sequence"] == 2

    head = db_session.get(EvidenceCustodyHead, record.id)
    assert head is not None
    head.last_hash = "f" * 64
    db_session.commit()
    mismatch = verify_custody_chain(db_session, tenant_id, record.id)
    assert mismatch["valid"] is False


def test_custody_api_list_verify_rbac_and_tenant_isolation(app):
    with TestClient(app) as owner:
        tenant_id, _ = _setup_tenant(owner)
        data = b"synthetic custody api content"
        record = _upload(owner, data)
        verified = owner.post(
            f"/api/v1/evidence/{record['id']}/verify", headers=csrf_headers(owner)
        )
        assert verified.status_code == 200

        listed = owner.get(f"/api/v1/evidence/{record['id']}/custody")
        assert listed.status_code == 200, listed.text
        items = listed.json()["items"]
        assert [item["sequence"] for item in items] == [1, 2]
        assert [item["event_type"] for item in items] == ["ingested", "verified"]
        assert items[0]["prev_hash"] == GENESIS_HASH
        assert items[1]["prev_hash"] == items[0]["event_hash"]
        assert len(items[0]["event_hash"]) == 64
        assert data.decode() not in listed.text
        assert items[1]["details"]["digest_matches"] is True

        verified_chain = owner.get(f"/api/v1/evidence/{record['id']}/custody/verify")
        assert verified_chain.status_code == 200, verified_chain.text
        assert verified_chain.json() == {
            "valid": True,
            "checked_events": 2,
            "first_invalid_sequence": None,
            "head_sequence": 2,
            "computed_last_hash": items[-1]["event_hash"],
        }

        invite_and_accept(app, owner, email="analyst@example.org", role="analyst")
        invite_and_accept(app, owner, email="reviewer@example.org", role="reviewer")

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
            assert analyst.get(f"/api/v1/evidence/{record['id']}/custody").status_code == 200
            denied = analyst.get(f"/api/v1/evidence/{record['id']}/custody/verify")
            assert denied.status_code == 403
            assert denied.json()["error"]["code"] == "authz.denied"

        with TestClient(app) as reviewer:
            login = reviewer.post(
                "/api/v1/auth/login",
                json={
                    "tenant_slug": "alpha-workspace",
                    "email": "reviewer@example.org",
                    "password": PASSWORD,
                },
            )
            assert login.status_code == 200, login.text
            assert reviewer.get(f"/api/v1/evidence/{record['id']}/custody").status_code == 200
            allowed = reviewer.get(f"/api/v1/evidence/{record['id']}/custody/verify")
            assert allowed.status_code == 200
            assert allowed.json()["valid"] is True

        evidence_id = record["id"]
        assert tenant_id == uuid.UUID(record["tenant_id"])

    with TestClient(app) as beta:
        registered = register_org(beta, slug="beta-ws", email="beta@example.org")
        assert registered.status_code == 201
        assert beta.get(f"/api/v1/evidence/{evidence_id}/custody").status_code == 404
        assert beta.get(f"/api/v1/evidence/{evidence_id}/custody/verify").status_code == 404


def _run_alembic(tmp_path, monkeypatch, action: str) -> None:
    api_dir = Path(__file__).resolve().parents[1]
    database_url = f"sqlite+pysqlite:///{(tmp_path / 'migration.db').as_posix()}"
    monkeypatch.setenv("DHARMA_DATABASE_URL", database_url)
    monkeypatch.setenv("DHARMA_JWT_SECRET", "migration-test-jwt-secret-longer-than-32-chars")
    monkeypatch.setenv("DHARMA_MASTER_KEY", MFA_MASTER_KEY)
    monkeypatch.setenv("DHARMA_MFA_KEY", MFA_SECRET_KEY)
    get_settings.cache_clear()
    try:
        config = Config(str(api_dir / "alembic.ini"))
        config.set_main_option("script_location", str(api_dir / "alembic"))
        if action == "upgrade":
            command.upgrade(config, "head")
        else:
            command.downgrade(config, "base")
    finally:
        get_settings.cache_clear()


def test_migration_creates_append_only_custody_triggers(tmp_path, monkeypatch):
    _run_alembic(tmp_path, monkeypatch, "upgrade")
    engine = build_engine(f"sqlite+pysqlite:///{(tmp_path / 'migration.db').as_posix()}")
    try:
        with Session(engine) as session:
            tenant = Tenant(slug="migration-ws", name="Migration Workspace", jurisdiction="IN")
            session.add(tenant)
            session.flush()
            record = EvidenceRecord(
                tenant_id=tenant.id,
                title="Migration evidence",
                content_type="text/plain",
                size_bytes=4,
                sha256_digest=hashlib.sha256(b"migration").hexdigest(),
                storage_uri=f"tenant-store://{tenant.id}/evidence/{uuid.uuid4()}",
                storage_key_version=1,
            )
            session.add(record)
            session.flush()
            event = append_custody_event(
                session,
                tenant_id=tenant.id,
                evidence_id=record.id,
                event_type=CustodyEventType.INGESTED,
                details={"sha256": record.sha256_digest},
            )
            session.commit()
            event_id = event.id
            head = session.get(EvidenceCustodyHead, record.id)
            assert head is not None
            assert head.last_sequence == 1
            assert event.prev_hash == GENESIS_HASH
            assert len(event.event_hash) == 64

        with Session(engine) as session:
            with pytest.raises(DatabaseError, match="append-only"):
                session.execute(
                    update(EvidenceCustodyEvent)
                    .where(EvidenceCustodyEvent.id == event_id)
                    .values(details={"tampered": True})
                )
            session.rollback()
            with pytest.raises(DatabaseError, match="append-only"):
                session.execute(
                    delete(EvidenceCustodyEvent).where(EvidenceCustodyEvent.id == event_id)
                )
            session.rollback()
    finally:
        engine.dispose()


def test_migration_downgrade_removes_custody_chain(tmp_path, monkeypatch):
    _run_alembic(tmp_path, monkeypatch, "upgrade")
    engine = build_engine(f"sqlite+pysqlite:///{(tmp_path / 'migration.db').as_posix()}")
    try:
        with engine.connect() as connection:
            columns = {
                row[1]
                for row in connection.exec_driver_sql("PRAGMA table_info(evidence_custody_events)")
            }
            assert {"sequence", "prev_hash", "event_hash"} <= columns
            tables = {
                row[0]
                for row in connection.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            assert "evidence_custody_heads" in tables
    finally:
        engine.dispose()
    _run_alembic(tmp_path, monkeypatch, "downgrade")
    engine = build_engine(f"sqlite+pysqlite:///{(tmp_path / 'migration.db').as_posix()}")
    try:
        with engine.connect() as connection:
            tables = {
                row[0]
                for row in connection.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            assert "evidence_custody_events" not in tables
    finally:
        engine.dispose()
