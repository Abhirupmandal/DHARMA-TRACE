"""integrity alerts for failed checkpoint verification

Revision ID: f6a7b8c9d0e1
Revises: e5f6a7b8c9d0
Create Date: 2026-12-25 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from dharma_trace.db import UTCDateTime

revision: str = "f6a7b8c9d0e1"
down_revision: str | Sequence[str] | None = "e5f6a7b8c9d0"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_SCOPED_TABLES = ("integrity_alerts",)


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
        "integrity_alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("code", sa.String(length=80), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=20), nullable=False),
        sa.Column("summary", sa.String(length=500), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.Column("recipient_user_ids", sa.JSON(), nullable=False),
        sa.Column("recipient_emails", sa.JSON(), nullable=False),
        sa.Column("delivery", sa.JSON(), nullable=False),
        sa.Column("occurrences", sa.Integer(), nullable=False),
        sa.Column("created_at", UTCDateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", UTCDateTime(timezone=True), nullable=False),
        sa.Column("resolved_at", UTCDateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name=op.f("fk_integrity_alerts_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_integrity_alerts")),
    )
    op.create_index(
        op.f("ix_integrity_alerts_tenant_id"),
        "integrity_alerts",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_integrity_alerts_tenant_created",
        "integrity_alerts",
        ["tenant_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_integrity_alerts_tenant_resolved",
        "integrity_alerts",
        ["tenant_id", "resolved_at"],
        unique=False,
    )
    _enable_postgres_tenant_isolation()


def downgrade() -> None:
    _disable_postgres_tenant_isolation()
    op.drop_index("ix_integrity_alerts_tenant_resolved", table_name="integrity_alerts")
    op.drop_index("ix_integrity_alerts_tenant_created", table_name="integrity_alerts")
    op.drop_index(op.f("ix_integrity_alerts_tenant_id"), table_name="integrity_alerts")
    op.drop_table("integrity_alerts")
