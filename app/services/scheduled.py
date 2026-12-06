"""Scheduled send. The browser encrypts and signs the message exactly as for an immediate send; the server holds the finished ciphertext and
hands it to the normal send path when the time comes (same limits, same checks, same federation queueing)."""
from __future__ import annotations

import json
import logging
import re
from datetime import datetime, timedelta

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.models import ScheduledChat, ScheduledMail, User
from app.models.base import utcnow
from app.services import chat as chat_svc
from app.services import mailbox as mb

log = logging.getLogger("tormail")
MIN_DELAY = timedelta(minutes=1)
KEEP_FINISHED = timedelta(days=7)
MAX_ATTEMPTS = 5
USERNAME = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")


class ScheduleError(Exception):
    pass


def _iso(dt: datetime | None) -> str | None:
    return dt.replace(microsecond=0).isoformat() + "Z" if dt else None


def item(row: ScheduledMail, with_ciphertext: bool = True) -> dict:
    d = {"id": str(row.id), "recipients": json.loads(row.recipients), "deliver_at": _iso(row.deliver_at), "state": row.state,
         "error": row.error, "created_at": _iso(row.created_at)}
    if with_ciphertext and row.ciphertext:
        d["ciphertext"] = row.ciphertext.decode()
    return d


def create(db: Session, settings: Settings, user: User, recipients: list[str], ciphertext: str, deliver_at: datetime,
           now: datetime | None = None) -> dict:
    now = now or utcnow()
    raw = mb.validate_ciphertext(ciphertext, settings)
    names, _remote = mb._split_recipients(settings, recipients)     # same address rules as an immediate send
    if any(not USERNAME.fullmatch(n) for n in names):
        raise ScheduleError("One of the recipient names is not a valid username.")
    if len(recipients) > settings.max_recipients:
        raise ScheduleError(f"At most {settings.max_recipients} recipients")
    if deliver_at < now + MIN_DELAY:
        raise ScheduleError("Choose a time at least a minute from now.")
    if deliver_at > now + timedelta(days=settings.scheduled_max_days):
        raise ScheduleError(f"Choose a time within {settings.scheduled_max_days} days.")
    pending = db.scalar(select(func.count()).select_from(ScheduledMail).where(ScheduledMail.sender_id == user.id, ScheduledMail.state.in_(("pending", "sending"))))
    if pending >= settings.scheduled_max_pending:
        raise ScheduleError(f"You can have at most {settings.scheduled_max_pending} scheduled messages.")
    row = ScheduledMail(sender_id=user.id, recipients=json.dumps(recipients), ciphertext=raw, deliver_at=deliver_at, created_at=now)
    db.add(row)
    db.commit()
    return item(row)


def listing(db: Session, user: User) -> list[dict]:
    rows = db.scalars(select(ScheduledMail).where(ScheduledMail.sender_id == user.id, ScheduledMail.state != "cancelled")
                      .order_by(ScheduledMail.deliver_at)).all()
    return [item(r) for r in rows]


def cancel(db: Session, user: User, sched_id) -> bool:
    n = db.execute(update(ScheduledMail).where(ScheduledMail.id == sched_id, ScheduledMail.sender_id == user.id,
                                               ScheduledMail.state.in_(("pending", "failed")))
                   .values(state="cancelled", ciphertext=b"", finished_at=utcnow())).rowcount
    db.commit()
    return bool(n)


def run_due(factory: sessionmaker, settings: Settings, now: datetime | None = None) -> int:
    """Sends everything that is due. Returns how many were sent. One bad message never blocks the rest."""
    now = now or utcnow()
    sent = 0
    with factory() as db:
        ids = list(db.scalars(select(ScheduledMail.id).where(ScheduledMail.state == "pending", ScheduledMail.deliver_at <= now)
                              .order_by(ScheduledMail.deliver_at).limit(100)))
    for sid in ids:
        with factory() as db:
            claimed = db.execute(update(ScheduledMail).where(ScheduledMail.id == sid, ScheduledMail.state == "pending")
                                 .values(state="sending", attempts=ScheduledMail.attempts + 1)).rowcount
            db.commit()
            if not claimed:
                continue                                                # another worker took it
            row = db.get(ScheduledMail, sid)
            sender = db.get(User, row.sender_id)
            try:
                if sender is None or sender.suspended_at is not None:
                    raise mb.InvalidMessage("Your account cannot send right now.")
                mb.send(db, settings, sender, json.loads(row.recipients), row.ciphertext.decode(), now=now)
                row.state, row.ciphertext, row.error, row.finished_at = "sent", b"", None, now
                sent += 1
            except mb.SendLimited as e:                                  # try again after the limit resets, a few times
                row.state = "pending" if row.attempts < MAX_ATTEMPTS else "failed"
                row.deliver_at = now + timedelta(seconds=e.retry_after)
                row.error = "Sending limit reached; will retry" if row.state == "pending" else "Sending limit reached"
            except (mb.InvalidMessage, mb.UnknownRecipients, mb.MissingKey) as e:
                row.state, row.error, row.finished_at = "failed", str(e)[:200], now
            except Exception:  # noqa: BLE001
                log.error("event=scheduled_send_error")
                row.state = "pending" if row.attempts < MAX_ATTEMPTS else "failed"
                row.deliver_at = now + timedelta(minutes=5)
                row.error = "Temporary problem; will retry" if row.state == "pending" else "Could not send"
            db.commit()
    with factory() as db:                                                # finished rows do not live forever
        db.execute(delete(ScheduledMail).where(ScheduledMail.state.in_(("sent", "cancelled", "failed")), ScheduledMail.finished_at < now - KEEP_FINISHED))
        db.commit()
    return sent


# ---- scheduled chat messages ------------------------------------------------------------------------------


def chat_item(row: ScheduledChat) -> dict:
    d = {"id": str(row.id), "deliver_at": _iso(row.deliver_at), "state": row.state, "error": row.error, "created_at": _iso(row.created_at)}
    if row.ciphertext:
        d["ciphertext"] = row.ciphertext.decode()
    return d


def create_chat(db: Session, settings: Settings, user: User, chat_id, ciphertext: str, members_version: int, ttl: int | None,
                client_id: str, deliver_at: datetime, now: datetime | None = None) -> dict:
    now = now or utcnow()
    raw = chat_svc._armored(ciphertext, settings.chat_max_message_bytes)
    chat, _me = chat_svc._membership(db, user, chat_id)                 # raises NotFound for non-members
    if chat.members_version != members_version:
        raise chat_svc.MembersChanged(chat.members_version)
    if ttl is not None and ttl not in chat_svc.TTL_CHOICES:
        raise ScheduleError("Unsupported timer")
    if deliver_at < now + MIN_DELAY:
        raise ScheduleError("Choose a time at least a minute from now.")
    if deliver_at > now + timedelta(days=settings.scheduled_max_days):
        raise ScheduleError(f"Choose a time within {settings.scheduled_max_days} days.")
    pending = db.scalar(select(func.count()).select_from(ScheduledChat).where(ScheduledChat.sender_id == user.id, ScheduledChat.state.in_(("pending", "sending"))))
    if pending >= settings.scheduled_max_pending:
        raise ScheduleError(f"You can have at most {settings.scheduled_max_pending} scheduled messages.")
    row = ScheduledChat(sender_id=user.id, chat_id=chat.id, ciphertext=raw, members_version=members_version, ttl_seconds=ttl, client_id=client_id,
                        deliver_at=deliver_at, created_at=now)
    db.add(row)
    db.commit()
    return chat_item(row)


def chat_listing(db: Session, user: User, chat_id) -> list[dict]:
    chat_svc._membership(db, user, chat_id)
    rows = db.scalars(select(ScheduledChat).where(ScheduledChat.sender_id == user.id, ScheduledChat.chat_id == chat_id, ScheduledChat.state != "cancelled")
                      .order_by(ScheduledChat.deliver_at)).all()
    return [chat_item(r) for r in rows]


def cancel_chat(db: Session, user: User, chat_id, sched_id) -> bool:
    n = db.execute(update(ScheduledChat).where(ScheduledChat.id == sched_id, ScheduledChat.chat_id == chat_id, ScheduledChat.sender_id == user.id,
                                               ScheduledChat.state.in_(("pending", "failed")))
                   .values(state="cancelled", ciphertext=b"", finished_at=utcnow())).rowcount
    db.commit()
    return bool(n)


def run_due_chat(factory: sessionmaker, settings: Settings, now: datetime | None = None, notify=None) -> int:
    """Sends due chat messages through the normal send path. A message whose chat members changed is not sent (it would reach the wrong people)."""
    now = now or utcnow()
    sent = 0
    with factory() as db:
        ids = list(db.scalars(select(ScheduledChat.id).where(ScheduledChat.state == "pending", ScheduledChat.deliver_at <= now)
                              .order_by(ScheduledChat.deliver_at).limit(100)))
    for sid in ids:
        with factory() as db:
            claimed = db.execute(update(ScheduledChat).where(ScheduledChat.id == sid, ScheduledChat.state == "pending")
                                 .values(state="sending", attempts=ScheduledChat.attempts + 1)).rowcount
            db.commit()
            if not claimed:
                continue
            row = db.get(ScheduledChat, sid)
            sender = db.get(User, row.sender_id)
            notify_ids = []
            try:
                if sender is None or sender.suspended_at is not None:
                    raise chat_svc.Invalid("Your account cannot send right now.")
                chat_svc.send_message(db, settings, sender, row.chat_id, row.ciphertext.decode(), row.members_version, [], now=now,
                                      ttl=row.ttl_seconds, client_id=row.client_id)
                row.state, row.ciphertext, row.error, row.finished_at = "sent", b"", None, now
                notify_ids = [m for m in db.scalars(select(chat_svc.ChatMember.user_id).where(chat_svc.ChatMember.chat_id == row.chat_id))]
                sent += 1
            except chat_svc.MembersChanged:
                row.state, row.error, row.finished_at = "failed", "The people in this chat changed, so it was not sent. Write it again.", now
            except chat_svc.Limited as e:
                row.state = "pending" if row.attempts < MAX_ATTEMPTS else "failed"
                row.deliver_at = now + timedelta(seconds=getattr(e, "retry_after", None) or 60)
                row.error = "Sending limit reached; will retry" if row.state == "pending" else "Sending limit reached"
            except (chat_svc.ChatError,) as e:
                row.state, row.error, row.finished_at = "failed", (str(e) or "Could not send")[:200], now
            except Exception:  # noqa: BLE001
                log.error("event=scheduled_chat_error")
                row.state = "pending" if row.attempts < MAX_ATTEMPTS else "failed"
                row.deliver_at = now + timedelta(minutes=5)
                row.error = "Temporary problem; will retry" if row.state == "pending" else "Could not send"
            db.commit()
            if notify_ids and notify:
                notify(notify_ids)
    with factory() as db:
        db.execute(delete(ScheduledChat).where(ScheduledChat.state.in_(("sent", "cancelled", "failed")), ScheduledChat.finished_at < now - KEEP_FINISHED))
        db.commit()
    return sent
