"""Persist cloud jobs and normalized analysis results."""

import sqlalchemy as sa
from alembic import op


revision = "f2b74ec98501"
down_revision = "c4e8a2b91d70"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("analyses", sa.Column("result_data", sa.JSON(), nullable=True))
    op.create_table(
        "cloud_jobs",
        sa.Column("analysis_id", sa.String(36), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("claim_token", sa.String(36), nullable=True),
        sa.Column("external_task_id", sa.String(255), nullable=True),
        sa.Column("error_code", sa.String(50), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=True),
        sa.ForeignKeyConstraint(["analysis_id"], ["analyses.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("analysis_id"),
    )
    op.create_index("ix_cloud_jobs_available_at", "cloud_jobs", ["available_at"])


def downgrade() -> None:
    op.drop_index("ix_cloud_jobs_available_at", table_name="cloud_jobs")
    op.drop_table("cloud_jobs")
    op.drop_column("analyses", "result_data")
