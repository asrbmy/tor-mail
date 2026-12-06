from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy import false
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, utcnow

FOLDER_KINDS = ("inbox", "sent", "trash")


class Folder(Base):
    __tablename__ = "folders"
    __table_args__ = (
        UniqueConstraint("user_id", "kind", name="uq_folders_user_kind"),
        CheckConstraint("kind in ('inbox','sent','trash')", name="kind_valid"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)


class Message(Base):
    """One opaque OpenPGP message, encrypted in the browser to every recipient key and the sender's key.

    The server never sees subject or body. sender_id is NULLed when the sender deletes their account.
    """

    __tablename__ = "messages"
    __table_args__ = (CheckConstraint("size_bytes > 0", name="size_positive"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    sender_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    remote_sender: Mapped[str | None] = mapped_column(String(140), nullable=True)   # `name@server.onion` for a message received over federation
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False, index=True)
    sender_deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class MessageRecipient(Base):
    __tablename__ = "message_recipients"
    __table_args__ = (Index("ix_message_recipients_mailbox", "recipient_id", "folder_id", "delivered_at"),)

    message_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("messages.id", ondelete="CASCADE"), primary_key=True
    )
    recipient_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    folder_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("folders.id", ondelete="CASCADE"), nullable=False)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    starred: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)
    important: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)   # the reader's own flag, a view over inbox rows
    spam: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)        # the reader's own flag: hidden from Inbox and counts, listed in Spam
    archived: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false(), nullable=False)   # inbox rows only; hidden from Inbox, shown in Archive
    delivered_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class Draft(Base):
    """An unsent message, kept as an OpenPGP message encrypted in the browser to the author's own key (and signed by it).
    The server cannot read the recipients, subject or text; it sees only the owner, size and last-saved time."""
    __tablename__ = "drafts"
    __table_args__ = (Index("ix_drafts_user_updated", "user_id", "updated_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class MailLabels(Base):
    """One opaque, encrypted document per user holding their label names and which messages carry them. The browser encrypts it to the
    owner's own key; the server sees only the owner, size, a version counter (to stop two tabs overwriting each other) and the time."""
    __tablename__ = "mail_labels"

    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class UserDoc(Base):
    """Opaque encrypted per-user documents (contacts, folders, ...). Like MailLabels: the browser encrypts to the owner's own key; the
    server sees only owner, kind, size, version and time."""
    __tablename__ = "user_docs"

    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(24), primary_key=True)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class ScheduledMail(Base):
    """A message the browser already encrypted and signed, held until `deliver_at`. The server sees recipients and the time (as it does for
    any send), never the contents. After delivery the ciphertext is dropped from this table (the normal Sent copy remains)."""
    __tablename__ = "scheduled_mail"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    sender_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    recipients: Mapped[str] = mapped_column(Text, nullable=False)                       # JSON list of addresses
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    deliver_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    state: Mapped[str] = mapped_column(String(10), nullable=False, default="pending")   # pending | sending | sent | failed | cancelled
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class ScheduledChat(Base):
    """A chat message the browser already encrypted and signed, held until `deliver_at`. It is encrypted to the chat's members as they were when
    it was scheduled (`members_version`); if the member list changes before it is due it is NOT sent, because it would reach the wrong people.
    The server sees the chat and the time (as for any send), never the text. Text only: no attachments."""
    __tablename__ = "scheduled_chat"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    sender_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    chat_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("chats.id", ondelete="CASCADE"), nullable=False, index=True)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    members_version: Mapped[int] = mapped_column(Integer, nullable=False)
    ttl_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    client_id: Mapped[str] = mapped_column(String(36), nullable=False)
    deliver_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)
    state: Mapped[str] = mapped_column(String(10), nullable=False, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[str | None] = mapped_column(String(200), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
