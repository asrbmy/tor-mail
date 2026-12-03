"""federation: delivery jobs, inbound receipts, remote sender on messages

Revision ID: 0011
Revises: 0010
"""
import sqlalchemy as sa
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("messages") as batch:
        batch.add_column(sa.Column("remote_sender", sa.String(140), nullable=True))
    op.create_table(
        "federation_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("message_id", sa.Uuid(), sa.ForeignKey("messages.id", ondelete="CASCADE"), nullable=False),
        sa.Column("server", sa.String(70), nullable=False),
        sa.Column("recipients", sa.Text(), nullable=False),
        sa.Column("status", sa.String(10), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(), nullable=False),
        sa.Column("last_error", sa.String(40), nullable=False, server_default=""),
        sa.Column("results", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_federation_jobs_due", "federation_jobs", ["status", "next_attempt_at"])
    op.create_index("ix_federation_jobs_server", "federation_jobs", ["server", "status"])
    op.create_table(
        "federation_receipts",
        sa.Column("sender", sa.String(70), primary_key=True),
        sa.Column("message_id", sa.String(36), primary_key=True),
        sa.Column("results", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("federation_receipts")
    op.drop_index("ix_federation_jobs_server", table_name="federation_jobs")
    op.drop_index("ix_federation_jobs_due", table_name="federation_jobs")
    op.drop_table("federation_jobs")
    with op.batch_alter_table("messages") as batch:
        batch.drop_column("remote_sender")
