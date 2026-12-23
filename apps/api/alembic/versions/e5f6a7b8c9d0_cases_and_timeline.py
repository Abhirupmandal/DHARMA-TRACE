"""phase 2 cases, evidence links and case timeline events

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-23 00:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

from dharma_trace.db import UTCDateTime

revision: str = "e5f6a7b8c9d0"
down_revision: str | Sequence[str] | None = "d4e5f6a7b8c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_SCOPED_TABLES = ("cases", "case_evidence_links", "case_events")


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
        "cases",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("case_number", sa.String(length=60), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("classification", sa.String(length=64), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "open",
                "under_review",
                "closed",
                name="case_status",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("created_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("closed_at", UTCDateTime(timezone=True), nullable=True),
        sa.Column("created_at", UTCDateTime(timezone=True), nullable=False),
        sa.Column("updated_at", UTCDateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_cases_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name=op.f("fk_cases_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cases")),
        sa.UniqueConstraint("tenant_id", "case_number", name="uq_cases_tenant_number"),
    )
    op.create_index(op.f("ix_cases_tenant_id"), "cases", ["tenant_id"], unique=False)
    op.create_index("ix_cases_tenant_status", "cases", ["tenant_id", "status"], unique=False)
    op.create_index("ix_cases_tenant_created", "cases", ["tenant_id", "created_at"], unique=False)

    op.create_table(
        "case_evidence_links",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column("evidence_id", sa.Uuid(), nullable=False),
        sa.Column("linked_by_user_id", sa.Uuid(), nullable=True),
        sa.Column("note", sa.String(length=500), nullable=True),
        sa.Column("linked_at", UTCDateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            name=op.f("fk_case_evidence_links_case_id_cases"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence_records.id"],
            name=op.f("fk_case_evidence_links_evidence_id_evidence_records"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["linked_by_user_id"],
            ["users.id"],
            name=op.f("fk_case_evidence_links_linked_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name=op.f("fk_case_evidence_links_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_evidence_links")),
        sa.UniqueConstraint(
            "tenant_id",
            "case_id",
            "evidence_id",
            name="uq_case_evidence_tenant_case_evidence",
        ),
    )
    op.create_index(
        op.f("ix_case_evidence_links_tenant_id"),
        "case_evidence_links",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_case_evidence_links_case_id"),
        "case_evidence_links",
        ["case_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_case_evidence_links_evidence_id"),
        "case_evidence_links",
        ["evidence_id"],
        unique=False,
    )
    op.create_index(
        "ix_case_evidence_tenant_case",
        "case_evidence_links",
        ["tenant_id", "case_id"],
        unique=False,
    )
    op.create_index(
        "ix_case_evidence_tenant_evidence",
        "case_evidence_links",
        ["tenant_id", "evidence_id"],
        unique=False,
    )

    op.create_table(
        "case_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("case_id", sa.Uuid(), nullable=False),
        sa.Column(
            "event_type",
            sa.Enum(
                "case_created",
                "case_updated",
                "status_changed",
                "evidence_linked",
                "evidence_unlinked",
                name="case_event_type",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("actor_user_id", sa.Uuid(), nullable=True),
        sa.Column("evidence_id", sa.Uuid(), nullable=True),
        sa.Column("occurred_at", UTCDateTime(timezone=True), nullable=False),
        sa.Column("details", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_user_id"],
            ["users.id"],
            name=op.f("fk_case_events_actor_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["case_id"],
            ["cases.id"],
            name=op.f("fk_case_events_case_id_cases"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence_records.id"],
            name=op.f("fk_case_events_evidence_id_evidence_records"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenants.id"],
            name=op.f("fk_case_events_tenant_id_tenants"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_case_events")),
    )
    op.create_index(op.f("ix_case_events_tenant_id"), "case_events", ["tenant_id"], unique=False)
    op.create_index(op.f("ix_case_events_case_id"), "case_events", ["case_id"], unique=False)
    op.create_index(
        "ix_case_events_tenant_case_occurred",
        "case_events",
        ["tenant_id", "case_id", "occurred_at"],
        unique=False,
    )

    _enable_postgres_tenant_isolation()


def downgrade() -> None:
    _disable_postgres_tenant_isolation()
    op.drop_index("ix_case_events_tenant_case_occurred", table_name="case_events")
    op.drop_index(op.f("ix_case_events_case_id"), table_name="case_events")
    op.drop_index(op.f("ix_case_events_tenant_id"), table_name="case_events")
    op.drop_table("case_events")

    op.drop_index("ix_case_evidence_tenant_evidence", table_name="case_evidence_links")
    op.drop_index("ix_case_evidence_tenant_case", table_name="case_evidence_links")
    op.drop_index(op.f("ix_case_evidence_links_evidence_id"), table_name="case_evidence_links")
    op.drop_index(op.f("ix_case_evidence_links_case_id"), table_name="case_evidence_links")
    op.drop_index(op.f("ix_case_evidence_links_tenant_id"), table_name="case_evidence_links")
    op.drop_table("case_evidence_links")

    op.drop_index("ix_cases_tenant_created", table_name="cases")
    op.drop_index("ix_cases_tenant_status", table_name="cases")
    op.drop_index(op.f("ix_cases_tenant_id"), table_name="cases")
    op.drop_table("cases")
