"""Bind external jobs to their submission provider.

Revision ID: b7a53df084e1
Revises: 1e9d7b86c420
"""

from alembic import op
import sqlalchemy as sa


revision = "b7a53df084e1"
down_revision = "1e9d7b86c420"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("cloud_jobs", sa.Column("external_provider", sa.String(32), nullable=True))


def downgrade():
    if op.get_context().as_sql:
        raise RuntimeError("Check for Hybrid Analysis jobs before generating a downgrade.")
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(sa.text("LOCK TABLE cloud_jobs IN ACCESS EXCLUSIVE MODE"))
    if bind.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM cloud_jobs WHERE external_provider = 'hybrid_analysis')")):
        raise RuntimeError("Downgrade would lose Hybrid Analysis job provenance. Roll back the application first.")
    op.drop_column("cloud_jobs", "external_provider")
