"""Federation tables. They hold server identities and request ids only; never message content, keys of users or user lists."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, utcnow

STATUSES = ("pending", "trusted", "blocked", "revoked")


class RemoteServer(Base):
    """A server this operator knows about. Only `trusted` servers may send us requests. The public key is pinned: a changed key
    is never accepted silently (see federation/trust.py)."""

    __tablename__ = "remote_servers"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    onion: Mapped[str] = mapped_column(String(70), nullable=False, unique=True)
    status: Mapped[str] = mapped_column(String(12), nullable=False, default="pending")
    public_key: Mapped[str] = mapped_column(String(64), nullable=False)          # url-safe base64 of the raw Ed25519 key
    fingerprint: Mapped[str] = mapped_column(String(80), nullable=False)
    note: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class FederationNonce(Base):
    """Request ids already accepted from a sender, for replay protection. Rows older than the skew window are purged."""

    __tablename__ = "federation_nonces"
    __table_args__ = (Index("ix_federation_nonces_seen", "seen_at"),)

    sender: Mapped[str] = mapped_column(String(70), primary_key=True)
    request_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    seen_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


JOB_STATES = ("queued", "sending", "delivered", "dead")


class FederationJob(Base):
    """Durable outbound delivery: one row per (message, remote server). The ciphertext stays in `messages`; the job holds only the
    recipient usernames on that server. `delivered` is set only after the peer's signed acknowledgment is verified."""

    __tablename__ = "federation_jobs"
    __table_args__ = (Index("ix_federation_jobs_due", "status", "next_attempt_at"), Index("ix_federation_jobs_server", "server", "status"))

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    message_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("messages.id", ondelete="CASCADE"), nullable=True)           # a mail message, or...
    chat_message_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("chat_messages.id", ondelete="CASCADE"), nullable=True)   # ...a chat message
    server: Mapped[str] = mapped_column(String(70), nullable=False)
    recipients: Mapped[str] = mapped_column(Text, nullable=False)            # JSON list of usernames on that server
    status: Mapped[str] = mapped_column(String(10), nullable=False, default="queued")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_error: Mapped[str] = mapped_column(String(40), nullable=False, default="")     # fixed codes only
    results: Mapped[str] = mapped_column(Text, nullable=False, default="")  # JSON {username: accepted|unknown|no_key} once acknowledged
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class FederationReceipt(Base):
    """Inbound idempotency: a (sender server, message id) pair is accepted once; repeats get the stored answer."""

    __tablename__ = "federation_receipts"

    sender: Mapped[str] = mapped_column(String(70), primary_key=True)
    message_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    results: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class FederationBlobIn(Base):
    """An encrypted attachment received from a trusted server, waiting for the chat message that references it. Opaque OpenPGP bytes.
    Rows nobody claims are purged after an hour."""

    __tablename__ = "federation_blobs_in"

    sender: Mapped[str] = mapped_column(String(70), primary_key=True)
    blob_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    data: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class FederationRotation(Base):
    """Our own key-rotation statement waiting to be delivered to one trusted peer. The statement is public (a new public key signed by
    the old key) and is retried with back-off until the peer acknowledges it, refuses it, or the attempts run out."""

    __tablename__ = "federation_rotations"
    __table_args__ = (Index("ix_federation_rotations_due", "state", "next_attempt_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    server: Mapped[str] = mapped_column(String(70), nullable=False)
    statement: Mapped[str] = mapped_column(Text, nullable=False)          # JSON {server, new_key, signature}
    state: Mapped[str] = mapped_column(String(10), nullable=False, default="queued")   # queued | sending | delivered | refused | dead
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_error: Mapped[str] = mapped_column(String(40), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
