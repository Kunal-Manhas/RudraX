
"""add execution mode to analyses

Revision ID: a91c2e7f4b60
Revises: 037334096055
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# Revision identifiers.
revision: str = "a91c2e7f4b60"
down_revision: Union[str, Sequence[str], None] = "037334096055"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "analyses",
        sa.Column(
            "execution_mode",
            sa.String(length=20),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column(
        "analyses",
        "execution_mode",
    )
