"""room for sealed administrator authenticator secrets

Revision ID: 0015
Revises: 0014
"""
import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.alter_column("totp_secret", existing_type=sa.String(32), type_=sa.String(255), existing_nullable=True)


def downgrade() -> None:
    # Sealed values do not fit in 32 characters; remove them (administrators re-enrol) before narrowing the column.
    op.execute("UPDATE users SET totp_secret = NULL WHERE length(totp_secret) > 32")
    with op.batch_alter_table("users") as batch:
        batch.alter_column("totp_secret", existing_type=sa.String(255), type_=sa.String(32), existing_nullable=True)
