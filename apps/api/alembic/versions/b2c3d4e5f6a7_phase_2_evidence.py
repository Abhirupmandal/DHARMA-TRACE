"""phase 2 evidence ingestion and storage

Revision ID: b2c3d4e5f6a7
Revises: 810ee25ed36a
Create Date: 2026-12-22 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from dharma_trace.db import UTCDateTime

revision: str = "b2c3d4e5f6a7"
down_revision: str | Sequence[str] | None = "810ee25ed36a"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_SCOPED_TABLES = ("evidence_records", "evidence_custody_events")


def _enable_postgres_tenant_isolation() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table in TENANT_SCOPED_TABLES:
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY tenant_isolation ON "{table}" '
            "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid) "
            "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)"
        )


def _disable_postgres_tenant_isolation() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table in TENANT_SCOPED_TABLES:
        op.execute(f'DROP POLICY IF EXISTS tenant_isolation ON "{table}"')


def upgrade() -> None:
    op.create_table(
        "evidence_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("content_type", sa.String(length=120), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256_digest", sa.String(length=64), nullable=False),
        sa.Column("storage_uri", sa.String(length=500), nullable=False),
        sa.Column("storage_key_version", sa.Integer(), nullable=False),
        sa.Column("original_preserved", sa.Boolean(), nullable=False),
        sa.Column(
            "status",
            sa.Enum("active", "archived", name="evidence_status", native_enum=False, create_constraint=True, length=32),
            nullable=False,
        ),
        sa.Column("metadata_json", sa.JSON(), nullable=False),
        sa.Column("handling_classification", sa.String(length=64), nullable=True),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("created_at", UTCDateTime(timezone=True), nullable=False),
        sa.Column("updated_at", UTCDateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], name=op.f("fk_evidence_records_created_by_user_id_users"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=op.f("fk_evidence_records_tenant_id_tenants"), ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidence_records")),
        sa.UniqueConstraint("tenant_id", "sha256_digest", name="uq_evidence_records_tenant_digest"),
    )
    op.create_index(op.f("ix_evidence_records_tenant_id"), "evidence_records", ["tenant_id"], unique=False)
    op.create_index("ix_evidence_records_tenant_created", "evidence_records", ["tenant_id", "created_at"], unique=False)

    op.create_table(
        "evidence_custody_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column(
            "event_type",
            sa.Enum(
                "ingested", "accessed", "verified", "exported", "transferred",
                name="custody_event_type", native_enum=False, create_constraint=True, length=32,
            ),
            nullable=False,
        ),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("occurred_at", UTCDateTime(timezone=True), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], name=op.f("fk_evidence_custody_events_actor_user_id_users"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_records.id"], name=op.f("fk_evidence_custody_events_evidence_id_evidence_records"), ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], name=op.f("fk_evidence_custody_events_tenant_id_tenants"), ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidence_custody_events")),
    )
    op.create_index(op.f("ix_evidence_custody_events_tenant_id"), "evidence_custody_events", ["tenant_id"], unique=False)
    op.create_index(op.f("ix_evidence_custody_events_evidence_id"), "evidence_custody_events", ["evidence_id"], unique=False)
    op.create_index("ix_evidence_custody_tenant_evidence", "evidence_custody_events", ["tenant_id", "evidence_id"], unique=False)

    _enable_postgres_tenant_isolation()


def downgrade() -> None:
    _disable_postgres_tenant_isolation()
    op.drop_index("ix_evidence_custody_tenant_evidence", table_name="evidence_custody_events")
    op.drop_index(op.f("ix_evidence_custody_events_evidence_id"), table_name="evidence_custody_events")
    op.drop_index(op.f("ix_evidence_custody_events_tenant_id"), table_name="evidence_custody_events")
    op.drop_table("evidence_custody_events")
    op.drop_index("ix_evidence_records_tenant_created", table_name="evidence_records")
    op.drop_index(op.f("ix_evidence_records_tenant_id"), table_name="evidence_records")
    op.drop_table("evidence_records")