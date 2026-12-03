"""federated chat: remote party of a direct chat, remote sender on chat messages, chat jobs

Revision ID: 0012
Revises: 0011
"""
import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("chat_messages") as batch:
        batch.add_column(sa.Column("remote_sender", sa.String(140), nullable=True))
    op.create_table(
        "chat_remotes",
        sa.Column("chat_id", sa.Uuid(), sa.ForeignKey("chats.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("address", sa.String(140), nullable=False),
        sa.Column("server", sa.String(70), nullable=False),
    )
    with op.batch_alter_table("federation_jobs") as batch:
        batch.alter_column("message_id", existing_type=sa.Uuid(), nullable=True)
        batch.add_column(sa.Column("chat_message_id", sa.Uuid(), sa.ForeignKey("chat_messages.id", ondelete="CASCADE"), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("federation_jobs") as batch:
        batch.drop_column("chat_message_id")
        batch.alter_column("message_id", existing_type=sa.Uuid(), nullable=False)
    op.drop_table("chat_remotes")
    with op.batch_alter_table("chat_messages") as batch:
        batch.drop_column("remote_sender")
