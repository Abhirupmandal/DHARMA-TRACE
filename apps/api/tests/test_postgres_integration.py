from __future__ import annotations

import hashlib
import os
import secrets
import time
import uuid
from collections.abc import Generator
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import psycopg
import pytest
from alembic.config import Config
from conftest import MFA_MASTER_KEY, MFA_SECRET_KEY
from psycopg import sql
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from alembic import command
from dharma_trace.config import get_settings
from dharma_trace.db import build_engine, set_tenant_context, utcnow
from dharma_trace.models import (
    AuditEvent,
    AuditHead,
    AuditOutcome,
    AuthSession,
    Case,
    CaseEvent,
    CaseEventType,
    CaseEvidenceLink,
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceCustodyHead,
    EvidenceRecord,
    IntegrityAlert,
    Invitation,
    Membership,
    RefreshToken,
    Role,
    Tenant,
    TenantKey,
    User,
)

RLS_TABLES = (
    "tenant_keys",
    "memberships",
    "invitations",
    "auth_sessions",
    "refresh_tokens",
    "audit_heads",
    "audit_events",
    "evidence_records",
    "evidence_custody_events",
    "evidence_custody_heads",
    "cases",
    "case_evidence_links",
    "case_events",
    "integrity_alerts",
)


@dataclass(frozen=True)
class PostgresTestEnv:
    admin_url: str
    runtime_url: str
    role: str
    database: str


@dataclass(frozen=True)
class SeedData:
    tenant_a: uuid.UUID
    tenant_b: uuid.UUID
    audit_event_a: uuid.UUID
    evidence_record_b: uuid.UUID
    custody_event_a: uuid.UUID


def _connect(dsn: str) -> psycopg.Connection:
    deadline = time.monotonic() + 30
    while True:
        try:
            return psycopg.connect(dsn, autocommit=True)
        except psycopg.OperationalError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def _apply_migrations(database_url: str) -> None:
    api_dir = Path(__file__).resolve().parents[1]
    overrides = {
        "DHARMA_DATABASE_URL": database_url,
        "DHARMA_ENVIRONMENT": "test",
        "DHARMA_SECURE_COOKIES": "false",
        "DHARMA_JWT_SECRET": "postgres-integration-test-jwt-secret-longer-than-32-chars",
        "DHARMA_MASTER_KEY": MFA_MASTER_KEY,
        "DHARMA_MFA_KEY": MFA_SECRET_KEY,
    }
    previous = {key: os.environ.get(key) for key in overrides}
    os.environ.update(overrides)
    get_settings.cache_clear()
    try:
        config = Config(str(api_dir / "alembic.ini"))
        config.set_main_option("script_location", str(api_dir / "alembic"))
        command.upgrade(config, "head")
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        get_settings.cache_clear()


def _psycopg_dsn(url: URL) -> str:
    return url.set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture(scope="module")
def postgres_env() -> Generator[PostgresTestEnv, None, None]:
    raw_admin_url = os.environ.get("DHARMA_TEST_POSTGRES_ADMIN_URL")
    if not raw_admin_url:
        pytest.skip("Set DHARMA_TEST_POSTGRES_ADMIN_URL to run PostgreSQL integration tests")

    admin_url = make_url(raw_admin_url)
    if not admin_url.drivername.startswith("postgresql"):
        pytest.fail("DHARMA_TEST_POSTGRES_ADMIN_URL must be a PostgreSQL URL")

    suffix = uuid.uuid4().hex[:12]
    role = f"dharma_test_{suffix}"
    database = f"dharma_test_{suffix}"
    role_password = secrets.token_hex(24)
    bootstrap_dsn = _psycopg_dsn(admin_url)
    role_created = False
    database_created = False

    try:
        with _connect(bootstrap_dsn) as conn:
            conn.execute(
                sql.SQL(
                    "CREATE ROLE {} WITH LOGIN PASSWORD {} "
                    "NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS"
                ).format(sql.Identifier(role), sql.Literal(role_password))
            )
            role_created = True
            conn.execute(
                sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database))
            )
            database_created = True

        test_admin_url = admin_url.set(database=database)
        test_runtime_url = test_admin_url.set(username=role, password=role_password)
        admin_dsn = _psycopg_dsn(test_admin_url)
        admin_url_text = test_admin_url.render_as_string(hide_password=False)
        runtime_url_text = test_runtime_url.render_as_string(hide_password=False)

        _apply_migrations(admin_url_text)

        with _connect(admin_dsn) as conn:
            conn.execute(
                sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
                    sql.Identifier(database), sql.Identifier(role)
                )
            )
            conn.execute(
                sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(sql.Identifier(role))
            )
            conn.execute(
                sql.SQL(
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}"
                ).format(sql.Identifier(role))
            )
            conn.execute(
                sql.SQL("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}").format(
                    sql.Identifier(role)
                )
            )
            conn.execute(
                sql.SQL("GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO {}").format(
                    sql.Identifier(role)
                )
            )

        yield PostgresTestEnv(
            admin_url=admin_url_text,
            runtime_url=runtime_url_text,
            role=role,
            database=database,
        )
    finally:
        with _connect(bootstrap_dsn) as conn:
            if database_created:
                conn.execute(
                    sql.SQL(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE datname = {} AND pid <> pg_backend_pid()"
                    ).format(sql.Literal(database))
                ).fetchall()
                conn.execute(
                    sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(database))
                )
            if role_created:
                conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))


def _seed_tenants(env: PostgresTestEnv) -> SeedData:
    now = utcnow()
    suffix = uuid.uuid4().hex[:10]
    engine = build_engine(env.admin_url)
    try:
        with Session(engine) as session:
            tenant_ids: dict[str, uuid.UUID] = {}
            evidence_ids: dict[str, uuid.UUID] = {}
            audit_events: dict[str, AuditEvent] = {}
            custody_events: dict[str, EvidenceCustodyEvent] = {}
            for key, label in (("a", "Alpha"), ("b", "Beta")):
                tenant = Tenant(
                    slug=f"pg-{key}-{suffix}", name=f"PG {label}", jurisdiction="IN"
                )
                user = User(
                    email=f"{key}-{suffix}@example.org",
                    full_name=f"PG {label} Owner",
                    password_hash="not-a-real-password-hash",
                )
                session.add_all([tenant, user])
                session.flush()

                session.add_all(
                    [
                        TenantKey(
                            tenant_id=tenant.id,
                            version=1,
                            wrapped_dek=f"wrapped-{key}".encode(),
                        ),
                        Membership(tenant_id=tenant.id, user_id=user.id, role=Role.OWNER),
                        Invitation(
                            tenant_id=tenant.id,
                            email=f"invite-{key}-{suffix}@example.org",
                            role=Role.ANALYST,
                            token_hash=hashlib.sha256(f"invite-{key}-{suffix}".encode()).hexdigest(),
                            expires_at=now + timedelta(days=1),
                        ),
                    ]
                )
                auth = AuthSession(
                    tenant_id=tenant.id,
                    user_id=user.id,
                    amr="pwd",
                    expires_at=now + timedelta(days=1),
                )
                session.add(auth)
                session.flush()
                session.add(
                    RefreshToken(
                        session_id=auth.id,
                        tenant_id=tenant.id,
                        user_id=user.id,
                        token_hash=hashlib.sha256(f"refresh-{key}-{suffix}".encode()).hexdigest(),
                        expires_at=now + timedelta(days=1),
                    )
                )

                audit_hash = hashlib.sha256(f"audit-{key}-{suffix}".encode()).hexdigest()
                audit = AuditEvent(
                    tenant_id=tenant.id,
                    sequence=1,
                    actor_user_id=user.id,
                    actor_type="user",
                    action="test.seeded",
                    resource_type="test",
                    resource_id=str(tenant.id),
                    outcome=AuditOutcome.SUCCESS,
                    details={"seed": True},
                    prev_hash="0" * 64,
                    event_hash=audit_hash,
                )
                session.add_all(
                    [
                        AuditHead(
                            tenant_id=tenant.id, last_sequence=1, last_hash=audit_hash
                        ),
                        audit,
                    ]
                )

                evidence = EvidenceRecord(
                    tenant_id=tenant.id,
                    title=f"PG evidence {key.upper()}",
                    content_type="text/plain",
                    size_bytes=4,
                    sha256_digest=hashlib.sha256(
                        f"evidence-{key}-{suffix}".encode()
                    ).hexdigest(),
                    storage_uri=f"tenant-store://{tenant.id}/evidence/{uuid.uuid4()}",
                    storage_key_version=1,
                    created_by_user_id=user.id,
                )
                session.add(evidence)
                session.flush()

                case = Case(
                    tenant_id=tenant.id,
                    case_number=f"PG-CASE-{key.upper()}-{suffix}",
                    title=f"PG case {key.upper()}",
                    created_by_user_id=user.id,
                )
                session.add(case)
                session.flush()
                session.add_all(
                    [
                        CaseEvidenceLink(
                            tenant_id=tenant.id,
                            case_id=case.id,
                            evidence_id=evidence.id,
                            linked_by_user_id=user.id,
                        ),
                        CaseEvent(
                            tenant_id=tenant.id,
                            case_id=case.id,
                            event_type=CaseEventType.CASE_CREATED,
                            actor_user_id=user.id,
                            details={"seed": True},
                        ),
                    ]
                )

                custody_hash = hashlib.sha256(f"custody-{key}-{suffix}".encode()).hexdigest()
                custody_event = EvidenceCustodyEvent(
                    tenant_id=tenant.id,
                    evidence_id=evidence.id,
                    sequence=1,
                    event_type=CustodyEventType.INGESTED,
                    actor_user_id=user.id,
                    details={"seed": True},
                    prev_hash="0" * 64,
                    event_hash=custody_hash,
                )
                session.add_all(
                    [
                        EvidenceCustodyHead(
                            evidence_id=evidence.id,
                            tenant_id=tenant.id,
                            last_sequence=1,
                            last_hash=custody_hash,
                        ),
                        custody_event,
                        IntegrityAlert(
                            tenant_id=tenant.id,
                            code="checkpoint_verification_failed",
                            fingerprint=hashlib.sha256(
                                f"alert-{key}-{suffix}".encode()
                            ).hexdigest(),
                            summary="Seeded integrity alert",
                            details={"seed": True},
                            recipient_user_ids=[str(user.id)],
                            recipient_emails=[user.email],
                            delivery={"in_app": "stored"},
                        ),
                    ]
                )
                tenant_ids[key] = tenant.id
                evidence_ids[key] = evidence.id
                audit_events[key] = audit
                custody_events[key] = custody_event

            session.flush()
            seed = SeedData(
                tenant_a=tenant_ids["a"],
                tenant_b=tenant_ids["b"],
                audit_event_a=audit_events["a"].id,
                evidence_record_b=evidence_ids["b"],
                custody_event_a=custody_events["a"].id,
            )
            session.commit()
            return seed
    finally:
        engine.dispose()


def test_postgres_rls_isolates_tenants_at_database_layer(postgres_env):
    seed = _seed_tenants(postgres_env)
    engine = build_engine(postgres_env.runtime_url)
    try:
        with Session(engine) as session:
            role_flags = session.execute(
                text(
                    "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
                )
            ).one()
            assert role_flags.rolsuper is False
            assert role_flags.rolbypassrls is False

            owners = dict(
                session.execute(
                    text(
                        "SELECT relname, pg_get_userbyid(relowner) FROM pg_class "
                        "WHERE relnamespace = 'public'::regnamespace AND relname = ANY(:tables)"
                    ),
                    {"tables": list(RLS_TABLES)},
                ).all()
            )
            assert all(owner != postgres_env.role for owner in owners.values())

            public_tables = session.execute(
                text(
                    "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'public'"
                )
            ).all()
            rls_state = {
                row.relname: (row.relrowsecurity, row.relforcerowsecurity)
                for row in public_tables
            }
            for table in RLS_TABLES:
                assert rls_state[table] == (True, True)

            policies = set(
                session.scalars(
                    text(
                        "SELECT tablename FROM pg_policies "
                        "WHERE schemaname = 'public' AND policyname = 'tenant_isolation'"
                    )
                ).all()
            )
            assert set(RLS_TABLES) <= policies
            session.rollback()

            # Unbound transactions see no tenant rows.
            for table in RLS_TABLES:
                count = session.execute(text(f'SELECT count(*) FROM "{table}"')).scalar_one()
                assert count == 0, table
                session.rollback()

            # With tenant A bound, each RLS table exposes only tenant A rows.
            for table in RLS_TABLES:
                set_tenant_context(session, seed.tenant_a)
                total = session.execute(text(f'SELECT count(*) FROM "{table}"')).scalar_one()
                assert total == 1, table
                own = session.execute(
                    text(f'SELECT count(*) FROM "{table}" WHERE tenant_id = :tenant_id'),
                    {"tenant_id": seed.tenant_a},
                ).scalar_one()
                other = session.execute(
                    text(f'SELECT count(*) FROM "{table}" WHERE tenant_id = :tenant_id'),
                    {"tenant_id": seed.tenant_b},
                ).scalar_one()
                assert own == 1, table
                assert other == 0, table
                session.rollback()

            # A cross-tenant INSERT is rejected by the RLS WITH CHECK policy.
            set_tenant_context(session, seed.tenant_a)
            with pytest.raises(DBAPIError, match="row-level security policy"):
                session.execute(
                    text(
                        "INSERT INTO evidence_records ("
                        "id, tenant_id, title, content_type, size_bytes, sha256_digest, "
                        "storage_uri, storage_key_version, original_preserved, status, "
                        "metadata_json, created_at, updated_at"
                        ") VALUES (:id, :tenant_id, 'cross tenant', 'text/plain', 1, "
                        ":digest, :uri, 1, true, 'active', '{}', now(), now())"
                    ),
                    {
                        "id": uuid.uuid4(),
                        "tenant_id": seed.tenant_b,
                        "digest": hashlib.sha256(b"cross-tenant").hexdigest(),
                        "uri": f"tenant-store://{seed.tenant_b}/evidence/{uuid.uuid4()}",
                    },
                )
            session.rollback()

            # Cross-tenant UPDATE and DELETE match no rows.
            set_tenant_context(session, seed.tenant_a)
            updated = session.execute(
                update(EvidenceRecord)
                .where(EvidenceRecord.tenant_id == seed.tenant_b)
                .values(title="hacked")
            )
            deleted = session.execute(
                delete(EvidenceRecord).where(EvidenceRecord.tenant_id == seed.tenant_b)
            )
            assert updated.rowcount == 0
            assert deleted.rowcount == 0
            session.rollback()

            # The transaction-local setting does not leak into the next request.
            set_tenant_context(session, seed.tenant_a)
            assert (
                session.execute(text("SELECT count(*) FROM evidence_records")).scalar_one()
                == 1
            )
            session.commit()
            assert (
                session.execute(text("SELECT count(*) FROM evidence_records")).scalar_one()
                == 0
            )
            session.rollback()
    finally:
        engine.dispose()

    admin_engine = build_engine(postgres_env.admin_url)
    try:
        with Session(admin_engine) as admin_session:
            record = admin_session.get(EvidenceRecord, seed.evidence_record_b)
            assert record is not None
            assert record.title == "PG evidence B"
    finally:
        admin_engine.dispose()


def test_postgres_append_only_triggers(postgres_env):
    seed = _seed_tenants(postgres_env)
    engine = build_engine(postgres_env.admin_url)
    try:
        with Session(engine) as session:
            trigger_sets = {
                "audit_events": {
                    "audit_events_no_update_delete",
                    "audit_events_no_truncate",
                },
                "evidence_custody_events": {
                    "evidence_custody_events_no_update_delete",
                    "evidence_custody_events_no_truncate",
                },
            }
            for table, expected in trigger_sets.items():
                triggers = set(
                    session.scalars(
                        text(
                            "SELECT tgname FROM pg_trigger "
                            "WHERE tgrelid = CAST(:table AS regclass) AND NOT tgisinternal"
                        ),
                        {"table": table},
                    ).all()
                )
                assert triggers == expected, table
            session.rollback()

            immutable_cases = (
                (AuditEvent, seed.audit_event_a, "audit_events", "audit_events is append-only"),
                (
                    EvidenceCustodyEvent,
                    seed.custody_event_a,
                    "evidence_custody_events",
                    "evidence_custody_events is append-only",
                ),
            )
            for model, event_id, table, message in immutable_cases:
                with pytest.raises(DBAPIError, match=message):
                    session.execute(
                        update(model)
                        .where(model.id == event_id)
                        .values(details={"tampered": True})
                    )
                session.rollback()
                with pytest.raises(DBAPIError, match=message):
                    session.execute(delete(model).where(model.id == event_id))
                session.rollback()
                with pytest.raises(DBAPIError, match=message):
                    session.execute(text(f"TRUNCATE TABLE {table}"))
                session.rollback()

            event = session.get(AuditEvent, seed.audit_event_a)
            assert event is not None
            assert event.details == {"seed": True}
            count = session.scalar(
                select(func.count()).select_from(AuditEvent).where(AuditEvent.id == seed.audit_event_a)
            )
            assert count == 1
            session.rollback()
    finally:
        engine.dispose()
