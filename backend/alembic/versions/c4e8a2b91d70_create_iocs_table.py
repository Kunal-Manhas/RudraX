
"""create iocs table

Revision ID: c4e8a2b91d70
Revises: a91c2e7f4b60
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c4e8a2b91d70"
down_revision: Union[str, Sequence[str], None] = "a91c2e7f4b60"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "iocs",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("analysis_id", sa.String(length=36), nullable=False),
        sa.Column("ioc_type", sa.String(length=30), nullable=False),
        sa.Column("value", sa.Text(), nullable=False),
        sa.Column("normalized_value", sa.Text(), nullable=False),
        sa.Column(
            "enrichment_status",
            sa.String(length=20),
            nullable=False,
            server_default="pending",
        ),
        sa.Column("enrichment_source", sa.String(length=50), nullable=True),
        sa.Column("enrichment_data", sa.JSON(), nullable=True),
        sa.Column(
            "last_enriched_at",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analyses.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "analysis_id",
            "ioc_type",
            "normalized_value",
            name="uq_ioc_analysis_type_value",
        ),
    )

    op.create_index(
        "ix_iocs_analysis_id",
        "iocs",
        ["analysis_id"],
    )

    op.create_index(
        "ix_iocs_ioc_type",
        "iocs",
        ["ioc_type"],
    )


def downgrade() -> None:
    op.drop_index("ix_iocs_ioc_type", table_name="iocs")
    op.drop_index("ix_iocs_analysis_id", table_name="iocs")
    op.drop_table("iocs")
