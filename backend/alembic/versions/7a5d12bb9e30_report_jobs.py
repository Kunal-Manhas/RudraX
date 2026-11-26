"""Persist investigation reports and the daily external-call quota."""

import sqlalchemy as sa
from alembic import op

revision = "7a5d12bb9e30"
down_revision = "4c891de3a276"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "investigation_reports",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("analysis_id", sa.String(36), sa.ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False),
        sa.Column("owner_digest", sa.String(64), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("model", sa.String(128)),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("error_code", sa.String(40)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True)),
        sa.Column("available_at", sa.DateTime(timezone=True)),
        sa.Column("claim_token", sa.String(36)),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("request_config", sa.JSON()),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("document", sa.JSON(), nullable=False),
        sa.Column("usage", sa.JSON()),
        sa.UniqueConstraint("analysis_id", "owner_digest", "fingerprint", name="uq_report_snapshot_owner"),
    )
    op.create_index("ix_investigation_reports_available_at", "investigation_reports", ["available_at"])
    op.create_table(
        "report_daily_usage",
        sa.Column("day", sa.Date(), primary_key=True),
        sa.Column("requests", sa.Integer(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("report_daily_usage")
    op.drop_index("ix_investigation_reports_available_at", table_name="investigation_reports")
    op.drop_table("investigation_reports")
