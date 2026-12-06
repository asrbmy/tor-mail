"""key revocation

Revision ID: 0018
Revises: 0017
"""
import sqlalchemy as sa
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("user_keys", sa.Column("revocation_certificate", sa.Text, nullable=True))
    op.add_column("user_keys", sa.Column("revoked_at", sa.DateTime, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("user_keys") as batch:
        batch.drop_column("revoked_at")
        batch.drop_column("revocation_certificate")
