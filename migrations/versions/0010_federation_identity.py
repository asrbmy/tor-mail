"""federation: remote servers and replay nonces

Revision ID: 0010
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "remote_servers",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("onion", sa.String(70), nullable=False, unique=True),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("public_key", sa.String(64), nullable=False),
        sa.Column("fingerprint", sa.String(80), nullable=False),
        sa.Column("note", sa.String(120), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "federation_nonces",
        sa.Column("sender", sa.String(70), primary_key=True),
        sa.Column("request_id", sa.String(64), primary_key=True),
        sa.Column("seen_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_federation_nonces_seen", "federation_nonces", ["seen_at"])


def downgrade() -> None:
    op.drop_index("ix_federation_nonces_seen", table_name="federation_nonces")
    op.drop_table("federation_nonces")
    op.drop_table("remote_servers")
