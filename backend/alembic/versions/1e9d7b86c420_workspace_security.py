"""Scope cloud samples by workspace and persist external provider quotas."""

import sqlalchemy as sa
from alembic import op

revision = "1e9d7b86c420"
down_revision = "7a5d12bb9e30"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("samples", sa.Column("workspace_digest", sa.String(64), nullable=False, server_default=""))
    op.drop_index("ix_samples_sha256", table_name="samples")
    op.create_index("ix_samples_sha256", "samples", ["sha256"])
    op.create_unique_constraint("uq_samples_workspace_sha256", "samples", ["workspace_digest", "sha256"])
    op.create_table(
        "provider_usage",
        sa.Column("provider", sa.String(24), primary_key=True),
        sa.Column("period", sa.String(16), primary_key=True),
        sa.Column("requests", sa.Integer(), nullable=False),
    )


def downgrade() -> None:
    # PostgreSQL rolls this back without data loss if workspaces contain matching hashes.
    op.drop_table("provider_usage")
    op.drop_constraint("uq_samples_workspace_sha256", "samples", type_="unique")
    op.drop_index("ix_samples_sha256", table_name="samples")
    op.create_index("ix_samples_sha256", "samples", ["sha256"], unique=True)
    op.drop_column("samples", "workspace_digest")
