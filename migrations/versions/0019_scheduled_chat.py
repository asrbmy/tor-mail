"""scheduled chat messages

Revision ID: 0019
Revises: 0018
"""
import sqlalchemy as sa
from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scheduled_chat",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column("sender_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("chat_id", sa.Uuid, sa.ForeignKey("chats.id", ondelete="CASCADE"), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary, nullable=False),
        sa.Column("members_version", sa.Integer, nullable=False),
        sa.Column("ttl_seconds", sa.Integer, nullable=True),
        sa.Column("client_id", sa.String(36), nullable=False),
        sa.Column("deliver_at", sa.DateTime, nullable=False),
        sa.Column("state", sa.String(10), nullable=False),
        sa.Column("attempts", sa.Integer, nullable=False),
        sa.Column("error", sa.String(200), nullable=True),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("finished_at", sa.DateTime, nullable=True),
    )
    op.create_index("ix_scheduled_chat_sender_id", "scheduled_chat", ["sender_id"])
    op.create_index("ix_scheduled_chat_chat_id", "scheduled_chat", ["chat_id"])
    op.create_index("ix_scheduled_chat_deliver_at", "scheduled_chat", ["deliver_at"])


def downgrade() -> None:
    op.drop_table("scheduled_chat")
