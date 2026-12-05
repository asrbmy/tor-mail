"""Mailbox logic. Every query is scoped to the acting user; callers never pass another user's id.

The server handles opaque ciphertext only. Subjects and bodies live inside the OpenPGP message, so
there is no server-side content search (search runs in the browser over decrypted messages).
"""
from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import Draft, MailLabels, UserDoc, FederationJob, Folder, Message, MessageRecipient, RemoteServer, User, utcnow
from app.models import UserKey
from app.security import policy, ratelimit

ARMOR_BEGIN = "-----BEGIN PGP MESSAGE-----"
ARMOR_END = "-----END PGP MESSAGE-----"
FOLDERS = ("inbox", "sent", "trash", "archive", "starred", "important", "spam")     # all but inbox/sent/trash are views over inbox rows (flags), not folders
VIEWS = ("inbox", "archive", "starred", "important", "spam")


class MailboxError(Exception):
    pass


class InvalidMessage(MailboxError):
    pass


class UnknownRecipients(MailboxError):
    pass


class SendLimited(MailboxError):
    def __init__(self, retry_after: int) -> None:
        super().__init__("send limit")
        self.retry_after = retry_after


class MissingKey(MailboxError):
    pass


class NotFound(MailboxError):
    pass


class BadCursor(MailboxError):
    pass


@dataclass
class Page:
    items: list[dict]
    next_cursor: str | None
    unread: int | None = None


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() + "Z" if dt else None


def _folder_id(db: Session, user_id: uuid.UUID, kind: str) -> uuid.UUID:
    fid = db.scalar(select(Folder.id).where(Folder.user_id == user_id, Folder.kind == kind))
    if fid is None:  # cannot happen for registered users; fail closed
        raise NotFound
    return fid


# ---- sending -------------------------------------------------------------------------------------


def validate_ciphertext(ciphertext: str, settings: Settings) -> bytes:
    """Structural check only: refuses obvious plaintext. It cannot prove the content is really encrypted."""
    data = ciphertext.strip()
    if not (data.startswith(ARMOR_BEGIN) and data.endswith(ARMOR_END)):
        raise InvalidMessage("Message must be an armored OpenPGP message")
    raw = data.encode()
    if len(raw) > settings.max_message_bytes:
        raise InvalidMessage("Message too large")
    return raw


def send(db: Session, settings: Settings, sender: User, recipients: list[str], ciphertext: str,
         now: datetime | None = None) -> "Sent":
    now = now or utcnow()
    raw = validate_ciphertext(ciphertext, settings)
    names, remote = _split_recipients(settings, recipients)
    total = len(names) + sum(len(v) for v in remote.values())
    if not total or total > settings.max_recipients:
        raise InvalidMessage(f"Between 1 and {settings.max_recipients} recipients required")

    stored = db.scalar(select(func.coalesce(func.sum(Message.size_bytes), 0)).where(Message.sender_id == sender.id))
    if stored + len(raw) * total > settings.mail_user_sent_quota_bytes:
        raise InvalidMessage("Storage limit for sent mail reached. Delete old sent messages first.")
    # Probing for usernames costs send budget exactly like a real send.
    uid = str(sender.id)
    if not ratelimit.hit(db, f"send:h:{uid}", settings.send_per_hour, 3600, now):
        db.commit()
        raise SendLimited(900)
    if not ratelimit.hit(db, f"send:d:{uid}", settings.send_per_day, 86400, now):
        db.commit()
        raise SendLimited(3600)

    users = {u.username: u for u in db.scalars(select(User).where(User.username.in_(names)))}
    missing = [n for n in names if n not in users]
    if missing:
        db.commit()
        raise UnknownRecipients(", ".join(missing))
    jobs = _remote_jobs(db, settings, remote)

    keyed = set(db.scalars(select(UserKey.user_id).where(
        UserKey.is_active.is_(True), UserKey.user_id.in_([u.id for u in users.values()] + [sender.id]))))
    if sender.id not in keyed:
        db.commit()
        raise MissingKey("You need to set up your encryption key before sending")
    nokey = [n for n in names if users[n].id not in keyed]
    if nokey:
        db.commit()
        raise MissingKey("No encryption key yet for: " + ", ".join(nokey))

    inbox = {
        f.user_id: f.id
        for f in db.scalars(select(Folder).where(Folder.kind == "inbox", Folder.user_id.in_([u.id for u in users.values()])))
    }
    msg = Message(sender_id=sender.id, ciphertext=raw, size_bytes=len(raw), created_at=now)
    db.add(msg)
    db.flush()
    for name in names:
        u = users[name]
        db.add(MessageRecipient(message_id=msg.id, recipient_id=u.id, folder_id=inbox[u.id], delivered_at=now))
    for server, usernames in jobs.items():          # durable jobs: the message is delivered later by the federation worker
        db.add(FederationJob(message_id=msg.id, server=server, recipients=json.dumps(usernames), status="queued",
                             next_attempt_at=now, created_at=now, updated_at=now))
    db.commit()
    sent = Sent(names)
    sent.queued = [f"{n}@{srv}" for srv, ns in jobs.items() for n in ns]       # accepted for background delivery, NOT yet delivered
    return sent


class Sent(list):
    """Local usernames the message was delivered to. `queued` lists remote addresses it will be sent to later."""
    queued: list[str] = []


def _split_recipients(settings: Settings, recipients: list[str]) -> tuple[list[str], dict[str, list[str]]]:
    """Local usernames, and remote usernames grouped by (validated) server. A remote address while federation is off is refused."""
    from app.federation import address
    local: list[str] = []
    remote: dict[str, list[str]] = {}
    for r in dict.fromkeys(recipients):
        if "@" not in r:
            local.append(policy.normalize_username(r))
            continue
        if not settings.federation_enabled:
            raise InvalidMessage("Federation is not enabled on this server")
        try:
            a = address.resolve(r, settings.federation_onion)
        except address.AddressError:
            raise InvalidMessage("Invalid recipient address") from None
        if a.is_local:
            local.append(a.username)
        else:
            remote.setdefault(a.server, []).append(a.username)
    return list(dict.fromkeys(local)), {k: list(dict.fromkeys(v)) for k, v in remote.items()}


def _remote_jobs(db: Session, settings: Settings, remote: dict[str, list[str]]) -> dict[str, list[str]]:
    for server in remote:
        peer = db.scalar(select(RemoteServer).where(RemoteServer.onion == server))
        if peer is None or peer.status != "trusted":
            db.commit()
            raise InvalidMessage("This server is not connected to that remote server")
        queued = db.scalar(select(func.count()).select_from(FederationJob).where(
            FederationJob.server == server, FederationJob.status.in_(("queued", "sending"))))
        if queued >= settings.federation_max_queue_per_server:
            db.commit()
            raise InvalidMessage("Too many messages are waiting for that server. Try again later.")
    return remote


# ---- listing -------------------------------------------------------------------------------------


def encode_cursor(ts: datetime, mid: uuid.UUID) -> str:
    return base64.urlsafe_b64encode(f"{ts.isoformat()}|{mid}".encode()).decode().rstrip("=")


def decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        text = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4)).decode()
        ts, mid = text.split("|", 1)
        return datetime.fromisoformat(ts), uuid.UUID(mid)
    except (ValueError, UnicodeDecodeError):
        raise BadCursor from None


def _recipient_item(row: MessageRecipient, msg: Message, sender_name: str | None, with_body: bool) -> dict:
    item = {
        "id": str(msg.id), "sender": sender_name, "created_at": _iso(msg.created_at),
        "delivered_at": _iso(row.delivered_at), "size_bytes": msg.size_bytes, "is_read": row.is_read,
        "starred": row.starred, "archived": row.archived, "important": row.important, "spam": row.spam,
        "deleted_at": _iso(row.deleted_at),
    }
    if with_body:
        item["ciphertext"] = msg.ciphertext.decode()
    return item


def list_folder(db: Session, settings: Settings, user: User, folder: str, cursor: str | None,
                limit: int | None) -> Page:
    if folder not in FOLDERS:
        raise NotFound
    limit = max(1, min(limit or settings.page_size_default, settings.page_size_max))
    after = decode_cursor(cursor) if cursor else None
    if folder == "sent":
        return _list_sent(db, user, after, limit)

    fid = _folder_id(db, user.id, "trash" if folder == "trash" else "inbox")
    key = MessageRecipient.deleted_at if folder == "trash" else MessageRecipient.delivered_at
    q = (
        select(MessageRecipient, Message, func.coalesce(User.username, Message.remote_sender))
        .join(Message, Message.id == MessageRecipient.message_id)
        .outerjoin(User, User.id == Message.sender_id)
        .where(MessageRecipient.recipient_id == user.id, MessageRecipient.folder_id == fid)
    )
    if folder == "inbox":
        q = q.where(MessageRecipient.archived.is_(False), MessageRecipient.spam.is_(False))
    elif folder == "archive":
        q = q.where(MessageRecipient.archived.is_(True), MessageRecipient.spam.is_(False))
    elif folder == "starred":
        q = q.where(MessageRecipient.starred.is_(True), MessageRecipient.spam.is_(False))
    elif folder == "important":
        q = q.where(MessageRecipient.important.is_(True), MessageRecipient.spam.is_(False))
    elif folder == "spam":
        q = q.where(MessageRecipient.spam.is_(True))
    if after:
        ts, mid = after
        q = q.where(or_(key < ts, and_(key == ts, MessageRecipient.message_id < mid)))
    rows = db.execute(q.order_by(key.desc(), MessageRecipient.message_id.desc()).limit(limit + 1)).all()
    more = len(rows) > limit
    rows = rows[:limit]
    items = [_recipient_item(r, m, name, True) for r, m, name in rows]
    nxt = None
    if more and rows:
        last_row = rows[-1][0]
        nxt = encode_cursor(getattr(last_row, key.key), last_row.message_id)
    unread = None
    if folder in VIEWS:
        fid = _folder_id(db, user.id, "inbox")
        unread = db.scalar(
            select(func.count()).select_from(MessageRecipient).where(
                MessageRecipient.recipient_id == user.id, MessageRecipient.folder_id == fid,
                MessageRecipient.is_read.is_(False), MessageRecipient.archived.is_(False), MessageRecipient.spam.is_(False),
            )
        )
    return Page(items, nxt, unread)


def _list_sent(db: Session, user: User, after, limit: int) -> Page:
    q = select(Message).where(Message.sender_id == user.id, Message.sender_deleted_at.is_(None))
    if after:
        ts, mid = after
        q = q.where(or_(Message.created_at < ts, and_(Message.created_at == ts, Message.id < mid)))
    msgs = list(db.scalars(q.order_by(Message.created_at.desc(), Message.id.desc()).limit(limit + 1)))
    more = len(msgs) > limit
    msgs = msgs[:limit]
    names = _recipient_names(db, [m.id for m in msgs])
    from app.federation import status as fed_status
    remote = fed_status.for_mail(db, [m.id for m in msgs])
    items = [
        {"id": str(m.id), "recipients": names.get(m.id, []), "created_at": _iso(m.created_at),
         "size_bytes": m.size_bytes, "ciphertext": m.ciphertext.decode(), "remote": remote.get(m.id, [])}
        for m in msgs
    ]
    return Page(items, encode_cursor(msgs[-1].created_at, msgs[-1].id) if more and msgs else None)


def _recipient_names(db: Session, ids: list[uuid.UUID]) -> dict[uuid.UUID, list[str]]:
    out: dict[uuid.UUID, list[str]] = {}
    if not ids:
        return out
    rows = db.execute(
        select(MessageRecipient.message_id, User.username)
        .join(User, User.id == MessageRecipient.recipient_id)
        .where(MessageRecipient.message_id.in_(ids))
        .order_by(User.username)
    )
    for mid, name in rows:
        out.setdefault(mid, []).append(name)
    return out


# ---- single message ------------------------------------------------------------------------------


def _recipient_row(db: Session, user: User, folder: str, mid: uuid.UUID):
    if folder not in ("inbox", "trash", "archive", "starred", "important", "spam"):
        return None
    fid = _folder_id(db, user.id, "trash" if folder == "trash" else "inbox")
    q = (
        select(MessageRecipient, Message, func.coalesce(User.username, Message.remote_sender))
        .join(Message, Message.id == MessageRecipient.message_id)
        .outerjoin(User, User.id == Message.sender_id)
        .where(MessageRecipient.message_id == mid, MessageRecipient.recipient_id == user.id,
               MessageRecipient.folder_id == fid)
    )
    if folder == "archive":
        q = q.where(MessageRecipient.archived.is_(True))
    elif folder == "important":
        q = q.where(MessageRecipient.important.is_(True))
    elif folder == "spam":
        q = q.where(MessageRecipient.spam.is_(True))
    return db.execute(q).first()


def get_message(db: Session, user: User, folder: str, mid: uuid.UUID) -> dict:
    """Returns the item or raises NotFound. Other users' messages are indistinguishable from missing ones."""
    if folder == "sent":
        m = db.scalar(select(Message).where(Message.id == mid, Message.sender_id == user.id,
                                            Message.sender_deleted_at.is_(None)))
        if m is None:
            raise NotFound
        names = _recipient_names(db, [m.id]).get(m.id, [])
        from app.federation import status as fed_status
        return {"id": str(m.id), "recipients": names, "created_at": _iso(m.created_at), "size_bytes": m.size_bytes,
                "ciphertext": m.ciphertext.decode(), "remote": fed_status.for_mail(db, [m.id]).get(m.id, [])}
    found = _recipient_row(db, user, folder, mid)
    if found is None:
        raise NotFound
    row, msg, sender = found
    return _recipient_item(row, msg, sender, True)


def set_flags(db: Session, user: User, mid: uuid.UUID, starred: bool | None = None, archived: bool | None = None,
              important: bool | None = None, spam: bool | None = None) -> None:
    """Per-reader flags on a message that is in the inbox folder (archived, important and spam messages stay in it; they are views).
    Marking spam clears archived (so Not spam returns it to the Inbox); these flags are the reader's own and are never shown to the sender."""
    found = _recipient_row(db, user, "inbox", mid)
    if found is None:
        raise NotFound
    if starred is not None:
        found[0].starred = starred
    if archived is not None:
        found[0].archived = archived
    if important is not None:
        found[0].important = important
    if spam is not None:
        found[0].spam = spam
        if spam:
            found[0].archived = False
    db.commit()


def summary(db: Session, user: User) -> dict:
    """Counts for the sidebar. Numbers only."""
    fid = _folder_id(db, user.id, "inbox")
    unread = db.scalar(select(func.count()).select_from(MessageRecipient).where(
        MessageRecipient.recipient_id == user.id, MessageRecipient.folder_id == fid,
        MessageRecipient.is_read.is_(False), MessageRecipient.archived.is_(False), MessageRecipient.spam.is_(False)))
    return {"inbox_unread": unread}


def set_read(db: Session, user: User, mid: uuid.UUID, is_read: bool) -> None:
    found = _recipient_row(db, user, "inbox", mid)
    if found is None:
        raise NotFound
    found[0].is_read = is_read
    db.commit()


def _collect_garbage(db: Session, mid: uuid.UUID) -> None:
    """Delete a message once nobody can reach it any more."""
    msg = db.get(Message, mid)
    if msg is None or (msg.sender_id is not None and msg.sender_deleted_at is None):
        return
    if db.scalar(select(func.count()).select_from(FederationJob).where(
            FederationJob.message_id == mid, FederationJob.status.in_(("queued", "sending")))):
        return          # still waiting to be delivered to a remote server
    if db.scalar(select(func.count()).select_from(MessageRecipient).where(MessageRecipient.message_id == mid)) == 0:
        db.delete(msg)


def delete_message(db: Session, user: User, folder: str, mid: uuid.UUID, now: datetime | None = None) -> str:
    """inbox -> trash; trash -> gone; sent -> hidden from the sender (gone once no recipient has it)."""
    now = now or utcnow()
    if folder == "sent":
        m = db.scalar(select(Message).where(Message.id == mid, Message.sender_id == user.id,
                                            Message.sender_deleted_at.is_(None)))
        if m is None:
            raise NotFound
        m.sender_deleted_at = now
        db.flush()
        _collect_garbage(db, mid)
        db.commit()
        return "deleted"
    found = _recipient_row(db, user, folder, mid)
    if found is None:
        raise NotFound
    row = found[0]
    if folder in VIEWS:
        row.folder_id, row.deleted_at, row.archived = _folder_id(db, user.id, "trash"), now, False
        db.commit()
        return "trashed"
    db.delete(row)
    db.flush()
    _collect_garbage(db, mid)
    db.commit()
    return "deleted"


def restore(db: Session, user: User, mid: uuid.UUID) -> None:
    found = _recipient_row(db, user, "trash", mid)
    if found is None:
        raise NotFound
    found[0].folder_id, found[0].deleted_at = _folder_id(db, user.id, "inbox"), None
    db.commit()


# ---- retention -----------------------------------------------------------------------------------


def purge_trash(db: Session, settings: Settings, now: datetime | None = None) -> int:
    """Permanently remove messages that have sat in trash longer than the retention period."""
    now = now or utcnow()
    cutoff = now - timedelta(days=settings.trash_purge_days)
    old = db.execute(
        select(MessageRecipient.message_id, MessageRecipient.recipient_id)
        .join(Folder, Folder.id == MessageRecipient.folder_id)
        .where(Folder.kind == "trash", MessageRecipient.deleted_at < cutoff)
    ).all()
    for mid, rid in old:
        db.execute(delete(MessageRecipient).where(MessageRecipient.message_id == mid,
                                                  MessageRecipient.recipient_id == rid))
        db.flush()
        _collect_garbage(db, mid)
    db.commit()
    return len(old)


# ---- drafts --------------------------------------------------------------------------------------
# A draft is an armored OpenPGP message the browser encrypted to the author's own key. It is validated like any message (so plaintext
# is refused) and is only ever returned to its owner. Nothing about recipients or subject is visible to the server.


class TooManyDrafts(Exception):
    pass


def _draft(db: Session, user: User, draft_id: uuid.UUID) -> Draft:
    row = db.get(Draft, draft_id)
    if row is None or row.user_id != user.id:           # someone else's draft looks exactly like a missing one
        raise NotFound
    return row


def _draft_view(row: Draft, with_body: bool = True) -> dict:
    out = {"id": str(row.id), "updated_at": _iso(row.updated_at), "size": row.size_bytes}
    if with_body:
        out["ciphertext"] = row.ciphertext.decode()
    return out


def list_drafts(db: Session, user: User, limit: int = 100) -> dict:
    rows = db.scalars(select(Draft).where(Draft.user_id == user.id).order_by(Draft.updated_at.desc()).limit(min(limit, 100))).all()
    return {"items": [_draft_view(r) for r in rows]}


def get_draft(db: Session, user: User, draft_id: uuid.UUID) -> dict:
    return _draft_view(_draft(db, user, draft_id))


def create_draft(db: Session, settings: Settings, user: User, ciphertext: str, now: datetime | None = None) -> dict:
    raw = validate_ciphertext(ciphertext, settings)
    if db.scalar(select(func.count()).select_from(Draft).where(Draft.user_id == user.id)) >= settings.max_drafts_per_user:
        raise TooManyDrafts
    row = Draft(user_id=user.id, ciphertext=raw, size_bytes=len(raw), updated_at=now or utcnow())
    db.add(row)
    db.commit()
    return _draft_view(row, with_body=False)


def update_draft(db: Session, settings: Settings, user: User, draft_id: uuid.UUID, ciphertext: str, now: datetime | None = None) -> dict:
    raw = validate_ciphertext(ciphertext, settings)
    row = _draft(db, user, draft_id)
    row.ciphertext, row.size_bytes, row.updated_at = raw, len(raw), now or utcnow()
    db.commit()
    return _draft_view(row, with_body=False)


def delete_draft(db: Session, user: User, draft_id: uuid.UUID) -> None:
    db.delete(_draft(db, user, draft_id))
    db.commit()


# ---- labels ---------------------------------------------------------------------------------------
# One encrypted document per user (label names and which messages carry them). The server cannot read it. Writes carry the version the
# browser last saw; a stale write is refused so two open tabs cannot silently overwrite each other.


class LabelsConflict(MailboxError):
    def __init__(self, current: int):
        super().__init__("conflict")
        self.current = current


def get_labels(db: Session, user: User) -> dict:
    row = db.get(MailLabels, user.id)
    if row is None:
        return {"version": 0, "ciphertext": None}
    return {"version": row.version, "ciphertext": row.ciphertext.decode(), "updated_at": _iso(row.updated_at)}


def put_labels(db: Session, settings: Settings, user: User, ciphertext: str, base_version: int, now: datetime | None = None) -> dict:
    raw = validate_ciphertext(ciphertext, settings)
    if len(raw) > settings.max_labels_bytes:
        raise MailboxError("labels document too large")
    row = db.get(MailLabels, user.id)
    current = row.version if row else 0
    if base_version != current:
        raise LabelsConflict(current)
    if row is None:
        db.add(MailLabels(user_id=user.id, ciphertext=raw, size_bytes=len(raw), version=1, updated_at=now or utcnow()))
    else:
        row.ciphertext, row.size_bytes, row.version, row.updated_at = raw, len(raw), current + 1, now or utcnow()
    db.commit()
    return {"version": current + 1}


# ---- generic encrypted per-user documents ----------------------------------------------------------------
DOC_KINDS = ("contacts", "chatfolders")


def _kind(kind: str) -> str:
    if kind not in DOC_KINDS:
        raise NotFound
    return kind


def get_doc(db: Session, user: User, kind: str) -> dict:
    row = db.get(UserDoc, (user.id, _kind(kind)))
    if row is None:
        return {"version": 0, "ciphertext": None}
    return {"version": row.version, "ciphertext": row.ciphertext.decode(), "updated_at": _iso(row.updated_at)}


def put_doc(db: Session, settings: Settings, user: User, kind: str, ciphertext: str, base_version: int) -> dict:
    kind = _kind(kind)
    raw = validate_ciphertext(ciphertext, settings)
    if len(raw) > settings.max_labels_bytes:
        raise MailboxError("document too large")
    row = db.get(UserDoc, (user.id, kind))
    current = row.version if row else 0
    if base_version != current:
        raise LabelsConflict(current)
    if row is None:
        db.add(UserDoc(user_id=user.id, kind=kind, ciphertext=raw, size_bytes=len(raw), version=1, updated_at=utcnow()))
    else:
        row.ciphertext, row.size_bytes, row.version, row.updated_at = raw, len(raw), current + 1, utcnow()
    db.commit()
    return {"version": current + 1}
