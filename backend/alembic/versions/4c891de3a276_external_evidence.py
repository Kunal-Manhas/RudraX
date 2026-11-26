"""Add sandbox consent and cached hash reputation metadata."""

import sqlalchemy as sa
from alembic import op


revision = "4c891de3a276"
down_revision = "f2b74ec98501"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("cloud_jobs", sa.Column("consent_at", sa.DateTime(timezone=True)))
    op.add_column("cloud_jobs", sa.Column("submission_started", sa.DateTime(timezone=True)))
    op.add_column("samples", sa.Column("hash_reputation", sa.JSON()))
    op.add_column("samples", sa.Column("hash_reputation_at", sa.DateTime(timezone=True)))


def downgrade() -> None:
    op.drop_column("samples", "hash_reputation_at")
    op.drop_column("samples", "hash_reputation")
    op.drop_column("cloud_jobs", "submission_started")
    op.drop_column("cloud_jobs", "consent_at")
