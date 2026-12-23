"""phase 2 evidence case reference

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-12-22 00:10:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c3d4e5f6a7b8"
down_revision: str | Sequence[str] | None = "b2c3d4e5f6a7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "evidence_records",
        sa.Column("case_reference", sa.String(length=120), nullable=True),
    )
    op.create_index(
        "ix_evidence_records_tenant_case",
        "evidence_records",
        ["tenant_id", "case_reference"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_evidence_records_tenant_case", table_name="evidence_records")
    with op.batch_alter_table("evidence_records") as batch_op:
        batch_op.drop_column("case_reference")
