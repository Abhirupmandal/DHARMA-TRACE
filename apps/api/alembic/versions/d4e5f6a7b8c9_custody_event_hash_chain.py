"""phase 2 custody event hash chain and append-only triggers

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-12-22 00:20:00.000000
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import sqlalchemy as sa
from alembic import op

from dharma_trace.db import UTCDateTime

revision: str = "d4e5f6a7b8c9"
down_revision: str | Sequence[str] | None = "c3d4e5f6a7b8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

GENESIS_HASH = "0" * 64


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _iso_utc(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _compute_hash(
    *,
    tenant_id: Any,
    evidence_id: Any,
    sequence: int,
    occurred_at: datetime,
    event_type: Any,
    actor_user_id: Any,
    details: dict[str, Any],
    prev_hash: str,
) -> str:
    payload = {
        "tenant_id": str(tenant_id),
        "evidence_id": str(evidence_id),
        "sequence": sequence,
        "occurred_at": _iso_utc(occurred_at),
        "event_type": str(event_type),
        "actor_user_id": str(actor_user_id) if actor_user_id else None,
        "details": details or {},
        "prev_hash": prev_hash,
    }
    return hashlib.sha256((prev_hash + "\n" + _canonical(payload)).encode("utf-8")).hexdigest()


def _enable_postgres_heads_isolation() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute('ALTER TABLE "evidence_custody_heads" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "evidence_custody_heads" FORCE ROW LEVEL SECURITY')
    op.execute(
        'CREATE POLICY tenant_isolation ON "evidence_custody_heads" '
        "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) "
        "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"
    )


def _disable_postgres_heads_isolation() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    op.execute('DROP POLICY IF EXISTS tenant_isolation ON "evidence_custody_heads"')


def _create_append_only_triggers() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute(
            """
            CREATE FUNCTION dharma_trace_custody_immutable() RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'evidence_custody_events is append-only';
            END;
            $$ LANGUAGE plpgsql
            """
        )
        op.execute(
            "CREATE TRIGGER evidence_custody_events_no_update_delete "
            "BEFORE UPDATE OR DELETE ON evidence_custody_events "
            "FOR EACH ROW EXECUTE FUNCTION dharma_trace_custody_immutable()"
        )
        op.execute(
            "CREATE TRIGGER evidence_custody_events_no_truncate "
            "BEFORE TRUNCATE ON evidence_custody_events "
            "FOR EACH STATEMENT EXECUTE FUNCTION dharma_trace_custody_immutable()"
        )
    elif dialect == "sqlite":
        # SQLite is development/test only. These triggers keep local behaviour
        # aligned with the PostgreSQL append-only triggers.
        op.execute(
            "CREATE TRIGGER evidence_custody_events_no_update "
            "BEFORE UPDATE ON evidence_custody_events "
            "BEGIN SELECT RAISE(ABORT, 'evidence_custody_events is append-only'); END"
        )
        op.execute(
            "CREATE TRIGGER evidence_custody_events_no_delete "
            "BEFORE DELETE ON evidence_custody_events "
            "BEGIN SELECT RAISE(ABORT, 'evidence_custody_events is append-only'); END"
        )


def _drop_append_only_triggers() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "postgresql":
        op.execute(
            "DROP TRIGGER IF EXISTS evidence_custody_events_no_update_delete "
            "ON evidence_custody_events"
        )
        op.execute(
            "DROP TRIGGER IF EXISTS evidence_custody_events_no_truncate "
            "ON evidence_custody_events"
        )
        op.execute("DROP FUNCTION IF EXISTS dharma_trace_custody_immutable()")
    elif dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS evidence_custody_events_no_update")
        op.execute("DROP TRIGGER IF EXISTS evidence_custody_events_no_delete")


def _backfill_custody_chain() -> None:
    """Seed sequence and hash fields for custody events created before DT-032."""

    bind = op.get_bind()
    events = sa.table(
        "evidence_custody_events",
        sa.column("id", sa.Uuid()),
        sa.column("tenant_id", sa.Uuid()),
        sa.column("evidence_id", sa.Uuid()),
        sa.column("event_type", sa.String()),
        sa.column("actor_user_id", sa.Uuid()),
        sa.column("occurred_at", UTCDateTime()),
        sa.column("details", sa.JSON()),
        sa.column("sequence", sa.Integer()),
        sa.column("prev_hash", sa.String()),
        sa.column("event_hash", sa.String()),
    )
    heads = sa.table(
        "evidence_custody_heads",
        sa.column("evidence_id", sa.Uuid()),
        sa.column("tenant_id", sa.Uuid()),
        sa.column("last_sequence", sa.Integer()),
        sa.column("last_hash", sa.String()),
        sa.column("updated_at", UTCDateTime()),
    )

    rows = bind.execute(
        sa.select(events).order_by(
            events.c.tenant_id,
            events.c.evidence_id,
            events.c.occurred_at,
            events.c.id,
        )
    ).mappings()

    chain_state: dict[Any, tuple[Any, int, str]] = {}
    now = datetime.now(UTC)
    for row in rows:
        evidence_id = row["evidence_id"]
        prior = chain_state.get(evidence_id)
        sequence = 1 if prior is None else prior[1] + 1
        prev_hash = GENESIS_HASH if prior is None else prior[2]
        details = row["details"] or {}
        event_hash = _compute_hash(
            tenant_id=row["tenant_id"],
            evidence_id=evidence_id,
            sequence=sequence,
            occurred_at=row["occurred_at"],
            event_type=row["event_type"],
            actor_user_id=row["actor_user_id"],
            details=details,
            prev_hash=prev_hash,
        )
        bind.execute(
            events.update()
            .where(events.c.id == row["id"])
            .values(sequence=sequence, prev_hash=prev_hash, event_hash=event_hash)
        )
        chain_state[evidence_id] = (row["tenant_id"], sequence, event_hash)

    for evidence_id, (tenant_id, sequence, last_hash) in chain_state.items():
        bind.execute(
            heads.insert().values(
                evidence_id=evidence_id,
                tenant_id=tenant_id,
                last_sequence=sequence,
                last_hash=last_hash,
                updated_at=now,
            )
        )


def upgrade() -> None:
    op.create_table(
        "evidence_custody_heads",
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("last_sequence", sa.Integer(), nullable=False),
        sa.Column("last_hash", sa.String(length=64), nullable=False),
        sa.Column("updated_at", UTCDateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence_records.id"],
            name=op.f("fk_evidence_custody_heads_evidence_id_evidence_records"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name=op.f("fk_evidence_custody_heads_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("evidence_id", name=op.f("pk_evidence_custody_heads")),
    )
    op.create_index(
        op.f("ix_evidence_custody_heads_tenant_id"),
        "evidence_custody_heads",
        ["tenant_id"],
        unique=False,
    )

    op.add_column(
        "evidence_custody_events", sa.Column("sequence", sa.Integer(), nullable=True)
    )
    op.add_column(
        "evidence_custody_events", sa.Column("prev_hash", sa.String(length=64), nullable=True)
    )
    op.add_column(
        "evidence_custody_events", sa.Column("event_hash", sa.String(length=64), nullable=True)
    )

    _backfill_custody_chain()

    with op.batch_alter_table("evidence_custody_events") as batch_op:
        batch_op.alter_column("sequence", existing_type=sa.Integer(), nullable=False)
        batch_op.alter_column(
            "prev_hash", existing_type=sa.String(length=64), nullable=False
        )
        batch_op.alter_column(
            "event_hash", existing_type=sa.String(length=64), nullable=False
        )
        batch_op.create_unique_constraint(
            "uq_custody_tenant_evidence_sequence",
            ["tenant_id", "evidence_id", "sequence"],
        )

    _enable_postgres_heads_isolation()
    _create_append_only_triggers()


def downgrade() -> None:
    _drop_append_only_triggers()
    _disable_postgres_heads_isolation()
    with op.batch_alter_table("evidence_custody_events") as batch_op:
        batch_op.drop_constraint(
            "uq_custody_tenant_evidence_sequence", type_="unique"
        )
        batch_op.drop_column("event_hash")
        batch_op.drop_column("prev_hash")
        batch_op.drop_column("sequence")
    op.drop_index(
        op.f("ix_evidence_custody_heads_tenant_id"),
        table_name="evidence_custody_heads",
    )
    op.drop_table("evidence_custody_heads")
