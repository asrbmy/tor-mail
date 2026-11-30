"""Operator tables. Nothing here holds message content, keys or contact relationships."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Index, Integer, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, utcnow


class SecurityEvent(Base):
    """Operational audit trail: administrator actions and server errors. `detail` is a short fixed-vocabulary string and
    never contains message text, keys or addresses. Old rows are purged (see scripts/purge.py)."""

    __tablename__ = "security_events"
    __table_args__ = (Index("ix_security_events_created", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    detail: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    count: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")   # high-volume kinds are folded into one row per minute


class AppSetting(Base):
    """Small operator switches that can change at run time (for example, whether registration is open)."""

    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(40), primary_key=True)
    value: Mapped[str] = mapped_column(String(200), nullable=False)


class AuditLog(Base):
    """Append-only record of administrative actions. Rows are hash-chained: each row's hash covers its content and the
    previous row's hash, so editing or deleting a row in the middle is detectable (`audit.verify`). The application has no
    code path that updates or deletes a row. Someone with direct database write access can still rewrite the whole chain,
    so ship the latest hash somewhere else if you need protection from that (see docs/ADMIN.md)."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_created", "created_at"),)

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    actor: Mapped[str] = mapped_column(String(64), nullable=False)          # username text, kept even after the account is deleted
    actor_role: Mapped[str] = mapped_column(String(16), nullable=False)
    action: Mapped[str] = mapped_column(String(40), nullable=False)
    target: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    result: Mapped[str] = mapped_column(String(12), nullable=False)         # ok | denied | failed
    meta: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False)


class AuditHead(Base):
    """One row holding the hash of the newest audit entry. Locked while appending so concurrent writers form one chain."""

    __tablename__ = "audit_head"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    row_hash: Mapped[str] = mapped_column(String(64), nullable=False)
