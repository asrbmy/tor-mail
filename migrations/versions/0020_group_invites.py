"""group invitations, send policy, invitations-only users

Revision ID: 0020
Revises: 0019
"""
import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("chats") as b:
        b.add_column(sa.Column("send_policy", sa.String(8), nullable=False, server_default="all"))
        b.create_check_constraint("ck_chats_send_policy_valid", "send_policy in ('all','admins')")
    with op.batch_alter_table("users") as b:
        b.add_column(sa.Column("invites_only", sa.Boolean, nullable=False, server_default=sa.false()))
    op.create_table(
        "chat_invites",
        sa.Column("id", sa.Uuid, primary_key=True),
        sa.Column("chat_id", sa.Uuid, sa.ForeignKey("chats.id", ondelete="CASCADE"), nullable=False),
        sa.Column("invitee_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("inviter_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("members_version", sa.Integer, nullable=False),
        sa.Column("meta_ciphertext", sa.LargeBinary, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.UniqueConstraint("chat_id", "invitee_id", name="uq_chat_invites_pair"),
    )
    op.create_index("ix_chat_invites_chat_id", "chat_invites", ["chat_id"])
    op.create_index("ix_chat_invites_invitee_id", "chat_invites", ["invitee_id"])


def downgrade() -> None:
    op.drop_table("chat_invites")
    with op.batch_alter_table("users") as b:
        b.drop_column("invites_only")
    with op.batch_alter_table("chats") as b:
        b.drop_constraint("ck_chats_send_policy_valid", type_="check")
        b.drop_column("send_policy")
