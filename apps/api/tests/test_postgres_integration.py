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
    CustodyEventType,
    EvidenceCustodyEvent,
    EvidenceCustodyHead,
    EvidenceRecord,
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
            tenant_a = Tenant(slug=f"pg-alpha-{suffix}", name="PG Alpha", jurisdiction="IN")
            tenant_b = Tenant(slug=f"pg-beta-{suffix}", name="PG Beta", jurisdiction="IN")
            session.add_all([tenant_a, tenant_b])
            session.flush()

            user_a = User(
                email=f"alpha-{suffix}@example.org",
                full_name="PG Alpha Owner",
                password_hash="not-a-real-password-hash",
            )
            user_b = User(
                email=f"beta-{suffix}@example.org",
                full_name="PG Beta Owner",
                password_hash="not-a-real-password-hash",
            )
            session.add_all([user_a, user_b])
            session.flush()

            session.add_all(
                [
                    TenantKey(tenant_id=tenant_a.id, version=1, wrapped_dek=b"wrapped-a"),
                    TenantKey(tenant_id=tenant_b.id, version=1, wrapped_dek=b"wrapped-b"),
                    Membership(tenant_id=tenant_a.id, user_id=user_a.id, role=Role.OWNER),
                    Membership(tenant_id=tenant_b.id, user_id=user_b.id, role=Role.OWNER),
                    Invitation(
                        tenant_id=tenant_a.id,
                        email=f"invite-a-{suffix}@example.org",
                        role=Role.ANALYST,
                        token_hash=hashlib.sha256(f"invite-a-{suffix}".encode()).hexdigest(),
                        expires_at=now + timedelta(days=1),
                    ),
                    Invitation(
                        tenant_id=tenant_b.id,
                        email=f"invite-b-{suffix}@example.org",
                        role=Role.ANALYST,
                        token_hash=hashlib.sha256(f"invite-b-{suffix}".encode()).hexdigest(),
                        expires_at=now + timedelta(days=1),
                    ),
                ]
            )

            auth_a = AuthSession(
                tenant_id=tenant_a.id,
                user_id=user_a.id,
                amr="pwd",
                expires_at=now + timedelta(days=1),
            )
            auth_b = AuthSession(
                tenant_id=tenant_b.id,
                user_id=user_b.id,
                amr="pwd",
                expires_at=now + timedelta(days=1),
            )
            session.add_all([auth_a, auth_b])
            session.flush()

            session.add_all(
                [
                    RefreshToken(
                        session_id=auth_a.id,
                        tenant_id=tenant_a.id,
                        user_id=user_a.id,
                        token_hash=hashlib.sha256(f"refresh-a-{suffix}".encode()).hexdigest(),
                        expires_at=now + timedelta(days=1),
                    ),
                    RefreshToken(
                        session_id=auth_b.id,
                        tenant_id=tenant_b.id,
                        user_id=user_b.id,
                        token_hash=hashlib.sha256(f"refresh-b-{suffix}".encode()).hexdigest(),
                        expires_at=now + timedelta(days=1),
                    ),
                ]
            )

            audit_hash_a = hashlib.sha256(f"audit-a-{suffix}".encode()).hexdigest()
            audit_hash_b = hashlib.sha256(f"audit-b-{suffix}".encode()).hexdigest()
            audit_a = AuditEvent(
                tenant_id=tenant_a.id,
                sequence=1,
                actor_user_id=user_a.id,
                actor_type="user",
                action="test.seeded",
                resource_type="test",
                resource_id=str(tenant_a.id),
                outcome=AuditOutcome.SUCCESS,
                details={"seed": True},
                prev_hash="0" * 64,
                event_hash=audit_hash_a,
            )
            audit_b = AuditEvent(
                tenant_id=tenant_b.id,
                sequence=1,
                actor_user_id=user_b.id,
                actor_type="user",
                action="test.seeded",
                resource_type="test",
                resource_id=str(tenant_b.id),
                outcome=AuditOutcome.SUCCESS,
                details={"seed": True},
                prev_hash="0" * 64,
                event_hash=audit_hash_b,
            )
            session.add_all(
                [
                    AuditHead(
                        tenant_id=tenant_a.id,
                        last_sequence=1,
                        last_hash=audit_hash_a,
                    ),
                    AuditHead(
                        tenant_id=tenant_b.id,
                        last_sequence=1,
                        last_hash=audit_hash_b,
                    ),
                    audit_a,
                    audit_b,
                ]
            )

            evidence_a = EvidenceRecord(
                tenant_id=tenant_a.id,
                title="PG evidence A",
                content_type="text/plain",
                size_bytes=4,
                sha256_digest=hashlib.sha256(f"evidence-a-{suffix}".encode()).hexdigest(),
                storage_uri=f"tenant-store://{tenant_a.id}/evidence/{uuid.uuid4()}",
                storage_key_version=1,
                created_by_user_id=user_a.id,
            )
            evidence_b = EvidenceRecord(
                tenant_id=tenant_b.id,
                title="PG evidence B",
                content_type="text/plain",
                size_bytes=4,
                sha256_digest=hashlib.sha256(f"evidence-b-{suffix}".encode()).hexdigest(),
                storage_uri=f"tenant-store://{tenant_b.id}/evidence/{uuid.uuid4()}",
                storage_key_version=1,
                created_by_user_id=user_b.id,
            )
            session.add_all([evidence_a, evidence_b])
            session.flush()

            custody_hash_a = hashlib.sha256(f"custody-a-{suffix}".encode()).hexdigest()
            custody_hash_b = hashlib.sha256(f"custody-b-{suffix}".encode()).hexdigest()
            session.add_all(
                [
                    EvidenceCustodyHead(
                        evidence_id=evidence_a.id,
                        tenant_id=tenant_a.id,
                        last_sequence=1,
                        last_hash=custody_hash_a,
                    ),
                    EvidenceCustodyHead(
                        evidence_id=evidence_b.id,
                        tenant_id=tenant_b.id,
                        last_sequence=1,
                        last_hash=custody_hash_b,
                    ),
                    EvidenceCustodyEvent(
                        tenant_id=tenant_a.id,
                        evidence_id=evidence_a.id,
                        sequence=1,
                        event_type=CustodyEventType.INGESTED,
                        actor_user_id=user_a.id,
                        details={"seed": True},
                        prev_hash="0" * 64,
                        event_hash=custody_hash_a,
                    ),
                    EvidenceCustodyEvent(
                        tenant_id=tenant_b.id,
                        evidence_id=evidence_b.id,
                        sequence=1,
                        event_type=CustodyEventType.INGESTED,
                        actor_user_id=user_b.id,
                        details={"seed": True},
                        prev_hash="0" * 64,
                        event_hash=custody_hash_b,
                    ),
                ]
            )
            session.commit()
            return SeedData(
                tenant_a=tenant_a.id,
                tenant_b=tenant_b.id,
                audit_event_a=audit_a.id,
                evidence_record_b=evidence_b.id,
            )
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

            owner = session.scalar(
                text(
                    "SELECT pg_get_userbyid(relowner) FROM pg_class "
                    "WHERE relname = 'audit_events' AND relnamespace = 'public'::regnamespace"
                )
            )
            assert owner != postgres_env.role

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


def test_postgres_append_only_audit_triggers(postgres_env):
    seed = _seed_tenants(postgres_env)
    engine = build_engine(postgres_env.admin_url)
    try:
        with Session(engine) as session:
            triggers = set(
                session.scalars(
                    text(
                        "SELECT tgname FROM pg_trigger "
                        "WHERE tgrelid = 'audit_events'::regclass AND NOT tgisinternal"
                    )
                ).all()
            )
            assert triggers == {
                "audit_events_no_update_delete",
                "audit_events_no_truncate",
            }
            session.rollback()

            with pytest.raises(DBAPIError, match="audit_events is append-only"):
                session.execute(
                    update(AuditEvent)
                    .where(AuditEvent.id == seed.audit_event_a)
                    .values(details={"tampered": True})
                )
            session.rollback()

            with pytest.raises(DBAPIError, match="audit_events is append-only"):
                session.execute(delete(AuditEvent).where(AuditEvent.id == seed.audit_event_a))
            session.rollback()

            with pytest.raises(DBAPIError, match="audit_events is append-only"):
                session.execute(text("TRUNCATE TABLE audit_events"))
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
