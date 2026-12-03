"""mail: per-recipient important and spam flags

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("message_recipients") as batch:
        batch.add_column(sa.Column("important", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("spam", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("message_recipients") as batch:
        batch.drop_column("spam")
        batch.drop_column("important")
