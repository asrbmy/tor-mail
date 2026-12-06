"""Chat tables. Like mail, the server holds opaque OpenPGP ciphertext; it never sees text, titles or file contents.

What the server *does* know (and the privacy policy says so): who is in which chat, who sent each message and when,
sizes, the disappearing-message timer, and each member's read position.
"""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, Integer, LargeBinary, String, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, utcnow


class Chat(Base):
    __tablename__ = "chats"
    __table_args__ = (CheckConstraint("kind in ('direct','group')", name="kind_valid"),
                      CheckConstraint("send_policy in ('all','admins')", name="send_policy_valid"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    kind: Mapped[str] = mapped_column(String(8), nullable=False)
    direct_key: Mapped[str | None] = mapped_column(String(80), unique=True, nullable=True)  # "<low id>:<high id>"
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)
    ttl_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)       # disappearing-message timer
    members_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)  # bumps on every membership change
    rev: Mapped[int] = mapped_column(Integer, default=0, nullable=False)              # bumps on any change (sync hint)
    last_seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    meta_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)  # group title, description and avatar, encrypted to members
    send_policy: Mapped[str] = mapped_column(String(8), default="all", nullable=False, server_default="all")   # all | admins (who may post)


class ChatInvite(Base):
    """A pending invitation to a group. `meta_ciphertext` is the group's encrypted details, already encrypted by the inviting
    admin to the members at that time plus the invitee; it only replaces the chat's when the invitee accepts and nothing changed."""
    __tablename__ = "chat_invites"
    __table_args__ = (UniqueConstraint("chat_id", "invitee_id", name="uq_chat_invites_pair"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    chat_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False, index=True)
    invitee_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    inviter_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    members_version: Mapped[int] = mapped_column(Integer, nullable=False)
    meta_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class ChatMember(Base):
    __tablename__ = "chat_members"
    __table_args__ = (
        CheckConstraint("role in ('admin','member')", name="role_valid"),
        Index("ix_chat_members_user", "user_id", "hidden"),
    )

    chat_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("chats.id", ondelete="CASCADE"), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role: Mapped[str] = mapped_column(String(8), default="member", nullable=False)
    joined_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    joined_seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)     # sees only messages with seq > this
    last_read_seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hidden: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class ChatMessage(Base):
    __tablename__ = "chat_messages"
    __table_args__ = (
        UniqueConstraint("chat_id", "seq", name="uq_chat_messages_chat_seq"),
        UniqueConstraint("chat_id", "sender_id", "client_id", name="uq_chat_messages_client"),   # a retried send is stored once
        CheckConstraint("size_bytes >= 0", name="size_nonnegative"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    chat_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    sender_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)   # emptied when deleted
    client_id: Mapped[str | None] = mapped_column(String(36), nullable=True)        # random id chosen by the sender, for idempotent retries
    remote_sender: Mapped[str | None] = mapped_column(String(140), nullable=True)   # `name@server.onion` when received over federation
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ChatBlob(Base):
    """An encrypted attachment. Opaque bytes; attached to the message that references it when that is sent."""

    __tablename__ = "chat_blobs"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    chat_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False, index=True)
    uploader_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    message_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("chat_messages.id", ondelete="CASCADE"), nullable=True, index=True)
    data: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


class ChatRemote(Base):
    """Marks a direct chat whose other party is a user on another server. That person is not a `ChatMember` (members are local
    accounts); this row names them. One local member plus one remote address."""

    __tablename__ = "chat_remotes"

    chat_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("chats.id", ondelete="CASCADE"), primary_key=True)
    address: Mapped[str] = mapped_column(String(140), nullable=False)       # `name@server.onion`
    server: Mapped[str] = mapped_column(String(70), nullable=False)
