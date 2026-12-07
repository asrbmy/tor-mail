"""Chat logic. Every query is scoped to the acting user's membership; callers never pass another user's id.

The server handles opaque ciphertext only. It enforces: membership, a membership-version check on every send (so a
message is never encrypted to a stale member list), disappearing-message expiry, and sender-only deletion.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta

from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import FederationBlobIn, Chat, ChatBlob, ChatInvite, ChatMember, ChatMessage, ChatRemote, FederationJob, RemoteServer, User, UserKey, utcnow
from app.security import policy, ratelimit

ARMOR_BEGIN = "-----BEGIN PGP MESSAGE-----"
ARMOR_END = "-----END PGP MESSAGE-----"
TTL_CHOICES = (30, 300, 3600, 86400, 604800)      # 30 s, 5 min, 1 h, 1 day, 1 week
PREVIEW_MAX_BYTES = 8 * 1024                      # larger last messages are not inlined in the chat list
SYNC_OVERLAP = timedelta(seconds=5)               # absorbs commit-order vs timestamp races in incremental sync
UNATTACHED_BLOB_TTL = timedelta(hours=1)
MAX_UNATTACHED_BLOBS = 5


class ChatError(Exception):
    pass


class NotFound(ChatError):
    pass


class Forbidden(ChatError):
    pass


class Invalid(ChatError):
    pass


class MissingKey(ChatError):
    pass


class UnknownUsers(ChatError):
    pass


class MembersChanged(ChatError):
    def __init__(self, current: int) -> None:
        super().__init__("members changed")
        self.current = current


class Limited(ChatError):
    def __init__(self, retry_after: int) -> None:
        super().__init__("limit")
        self.retry_after = retry_after


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() + "Z" if dt else None


def _armored(text: str, limit: int) -> bytes:
    data = text.strip()
    if not (data.startswith(ARMOR_BEGIN) and data.endswith(ARMOR_END)):
        raise Invalid("Must be an armored OpenPGP message")
    raw = data.encode()
    if len(raw) > limit:
        raise Invalid("Message too large")
    return raw


def _alive(now: datetime):
    return or_(ChatMessage.expires_at.is_(None), ChatMessage.expires_at > now)


def _membership(db: Session, user: User, chat_id: uuid.UUID, lock: bool = False) -> tuple[Chat, ChatMember]:
    """Returns (chat, my membership) or raises NotFound (also for chats you are not in: no existence oracle)."""
    stmt = select(Chat).where(Chat.id == chat_id)
    if lock:
        stmt = stmt.with_for_update()
    chat = db.scalar(stmt)
    me = db.get(ChatMember, (chat_id, user.id)) if chat else None
    if chat is None or me is None:
        raise NotFound
    return chat, me


def _touch(chat: Chat, now: datetime) -> None:
    chat.rev += 1
    chat.updated_at = now


def _check_keys(db: Session, users: list[User]) -> None:
    keyed = set(db.scalars(select(UserKey.user_id).where(UserKey.is_active.is_(True), UserKey.user_id.in_([u.id for u in users]))))
    missing = [u.username for u in users if u.id not in keyed]
    if missing:
        raise MissingKey("No encryption key yet for: " + ", ".join(missing))


def _refuse_invites_only(users: list[User]) -> None:
    names = [u.username for u in users if u.invites_only]
    if names:
        raise Invalid("These people only join groups by invitation, so invite them instead: " + ", ".join(names))


def _lookup(db: Session, names: list[str]) -> list[User]:
    clean = list(dict.fromkeys(policy.normalize_username(n) for n in names))
    found = {u.username: u for u in db.scalars(select(User).where(User.username.in_(clean)))}
    missing = [n for n in clean if n not in found]
    if missing:
        raise UnknownUsers(", ".join(missing))
    return [found[n] for n in clean]


def _limit(db: Session, key: str, limit: int, window: int, now: datetime) -> None:
    if not ratelimit.hit(db, key, limit, window, now):
        db.commit()
        raise Limited(min(window, 900))


# ---- creating chats ------------------------------------------------------------------------------------


def create_direct(db: Session, settings: Settings, user: User, other: str, now: datetime | None = None) -> Chat:
    now = now or utcnow()
    _limit(db, f"chatnew:{user.id}", settings.chat_new_per_hour, 3600, now)   # probing names costs budget
    db.commit()                                                                # ...even when the lookup below fails
    if "@" in other:
        return _create_remote_direct(db, settings, user, other, now)
    (peer,) = _lookup(db, [other])
    if peer.id == user.id:
        raise Invalid("You cannot start a chat with yourself")
    _check_keys(db, [user, peer])
    low, high = sorted([str(user.id), str(peer.id)])
    key = f"{low}:{high}"
    chat = db.scalar(select(Chat).where(Chat.direct_key == key))
    if chat is not None:
        for uid in (user.id, peer.id):
            m = db.get(ChatMember, (chat.id, uid))
            if m is None:                       # a party left earlier (account deleted and recreated is a new id)
                db.add(ChatMember(chat_id=chat.id, user_id=uid, role="member", joined_seq=chat.last_seq))
                chat.members_version += 1
        mine = db.get(ChatMember, (chat.id, user.id))
        if mine is not None and mine.hidden:
            mine.hidden = False
        _touch(chat, now)
        db.commit()
        return chat
    chat = Chat(kind="direct", direct_key=key, created_at=now, updated_at=now)
    db.add(chat)
    db.flush()
    db.add_all([ChatMember(chat_id=chat.id, user_id=user.id, role="member"),
                ChatMember(chat_id=chat.id, user_id=peer.id, role="member", hidden=True)])  # hidden until first message
    db.commit()
    return chat


def _create_remote_direct(db: Session, settings: Settings, user: User, text: str, now: datetime) -> Chat:
    """A one-to-one chat with `name@server.onion`. Only possible with a trusted server; the other party is not a local member."""
    from app.federation import address
    if not settings.federation_enabled:
        raise Invalid("Federation is not enabled on this server")
    try:
        addr = address.resolve(text, settings.federation_onion)
    except address.AddressError:
        raise Invalid("Invalid address") from None
    if addr.is_local:
        (peer,) = _lookup(db, [addr.username])
        return create_direct(db, settings, user, peer.username, now)
    peer_server = db.scalar(select(RemoteServer).where(RemoteServer.onion == addr.server, RemoteServer.status == "trusted"))
    if peer_server is None:
        raise Invalid("This server is not connected to that remote server")
    _check_keys(db, [user])
    return open_remote_chat(db, user, str(addr), addr.server, now)


def open_remote_chat(db: Session, user: User, full_address: str, server: str, now: datetime, hidden: bool = False) -> Chat:
    key = f"{user.id}@{full_address}"
    chat = db.scalar(select(Chat).where(Chat.direct_key == key))
    if chat is not None:
        mine = db.get(ChatMember, (chat.id, user.id))
        if mine is not None and mine.hidden and not hidden:
            mine.hidden = False
        _touch(chat, now)
        db.commit()
        return chat
    chat = Chat(kind="direct", direct_key=key, created_at=now, updated_at=now)
    db.add(chat)
    db.flush()
    db.add(ChatMember(chat_id=chat.id, user_id=user.id, role="member", hidden=hidden))
    db.add(ChatRemote(chat_id=chat.id, address=full_address, server=server))
    db.commit()
    return chat


def create_group(db: Session, settings: Settings, user: User, names: list[str], meta_ciphertext: str,
                 now: datetime | None = None) -> Chat:
    now = now or utcnow()
    _limit(db, f"chatnew:{user.id}", settings.chat_new_per_hour, 3600, now)
    db.commit()
    others = [u for u in _lookup(db, names) if u.id != user.id]
    if not others:
        raise Invalid("Add at least one other member")
    if len(others) + 1 > settings.chat_max_members:
        raise Invalid(f"A group can have at most {settings.chat_max_members} members")
    _check_keys(db, [user, *others])
    _refuse_invites_only(others)
    meta = _armored(meta_ciphertext, settings.chat_max_message_bytes)
    chat = Chat(kind="group", created_at=now, updated_at=now, meta_ciphertext=meta)
    db.add(chat)
    db.flush()
    db.add(ChatMember(chat_id=chat.id, user_id=user.id, role="admin"))
    db.add_all([ChatMember(chat_id=chat.id, user_id=u.id, role="member") for u in others])
    db.commit()
    return chat


# ---- reading -------------------------------------------------------------------------------------------


def member_rows(db: Session, chat_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[dict]]:
    out: dict[uuid.UUID, list[dict]] = {c: [] for c in chat_ids}
    if not chat_ids:
        return out
    rows = db.execute(select(ChatMember, User.username).join(User, User.id == ChatMember.user_id)
                      .where(ChatMember.chat_id.in_(chat_ids)).order_by(ChatMember.joined_at, User.username))
    for m, name in rows:
        out[m.chat_id].append({"username": name, "role": m.role, "last_read_seq": m.last_read_seq})
    for r in db.scalars(select(ChatRemote).where(ChatRemote.chat_id.in_(chat_ids))):
        # `remote` is explicit so the UI can label the person as being on another server. Read positions are never federated.
        out[r.chat_id].append({"username": r.address, "role": "member", "last_read_seq": 0, "remote": True, "server": r.server})
    return out


def chat_item(chat: Chat, me: ChatMember, members: list[dict], unread: int, last: dict | None) -> dict:
    return {
        "id": str(chat.id), "kind": chat.kind, "members": members, "members_version": chat.members_version,
        "rev": chat.rev, "updated_at": _iso(chat.updated_at), "ttl_seconds": chat.ttl_seconds, "last_seq": chat.last_seq,
        "send_policy": chat.send_policy, "my_role": me.role, "my_last_read_seq": me.last_read_seq, "my_joined_seq": me.joined_seq,
        "meta_ciphertext": chat.meta_ciphertext.decode() if chat.meta_ciphertext else None,
        "unread": unread, "last_message": last,
    }


def _msg_item(msg: ChatMessage, sender: str | None, blob_ids: list[uuid.UUID] | None = None, delivery: str | None = None) -> dict:
    return {
        "delivery": delivery,       # only set for your own messages sent to another server (see federation/status.py)
        "id": str(msg.id), "seq": msg.seq, "sender": sender, "created_at": _iso(msg.created_at),
        "expires_at": _iso(msg.expires_at), "size_bytes": msg.size_bytes, "deleted": msg.deleted_at is not None,
        "ciphertext": msg.ciphertext.decode() if msg.ciphertext is not None else None,
        "blobs": [str(b) for b in (blob_ids or [])],
    }


def list_chats(db: Session, user: User, after: datetime | None = None, now: datetime | None = None,
               overlap: bool = True) -> list[dict]:
    """My visible chats. With `after`, only chats changed since then (minus a small overlap for catch-up syncs)."""
    now = now or utcnow()
    stmt = (select(Chat, ChatMember).join(ChatMember, ChatMember.chat_id == Chat.id)
            .where(ChatMember.user_id == user.id, ChatMember.hidden.is_(False))
            .order_by(Chat.updated_at.desc()).limit(300))
    if after is not None:
        stmt = stmt.where(Chat.updated_at > (after - SYNC_OVERLAP if overlap else after))
    pairs = list(db.execute(stmt))
    ids = [c.id for c, _ in pairs]
    members = member_rows(db, ids)
    unread = dict(db.execute(
        select(ChatMessage.chat_id, func.count()).join(ChatMember, and_(ChatMember.chat_id == ChatMessage.chat_id, ChatMember.user_id == user.id))
        .where(ChatMessage.chat_id.in_(ids), ChatMessage.seq > ChatMember.last_read_seq, ChatMessage.seq > ChatMember.joined_seq,
               or_(ChatMessage.sender_id.is_(None), ChatMessage.sender_id != user.id), ChatMessage.deleted_at.is_(None), _alive(now))
        .group_by(ChatMessage.chat_id)).all()) if ids else {}
    # The newest visible message of every chat in ONE query (a window function), instead of one query per chat.
    lasts: dict[uuid.UUID, tuple] = {}
    if ids:
        ranked = (select(ChatMessage.id.label("mid"), func.row_number().over(partition_by=ChatMessage.chat_id, order_by=ChatMessage.seq.desc()).label("rn"))
                  .join(ChatMember, and_(ChatMember.chat_id == ChatMessage.chat_id, ChatMember.user_id == user.id))
                  .where(ChatMessage.chat_id.in_(ids), ChatMessage.seq > ChatMember.joined_seq, ChatMessage.deleted_at.is_(None), _alive(now))
                  .subquery())
        for m, sender in db.execute(
                select(ChatMessage, func.coalesce(User.username, ChatMessage.remote_sender)).outerjoin(User, User.id == ChatMessage.sender_id)
                .join(ranked, ranked.c.mid == ChatMessage.id).where(ranked.c.rn == 1)):
            lasts[m.chat_id] = (m, sender)
    out = []
    for chat, me in pairs:
        last = None
        if chat.id in lasts:
            m, sender = lasts[chat.id]
            last = _msg_item(m, sender)
            if m.size_bytes > PREVIEW_MAX_BYTES:
                last["ciphertext"] = None          # too big to inline; the client shows a generic preview
        out.append(chat_item(chat, me, members[chat.id], unread.get(chat.id, 0), last))
    return out


def get_chat(db: Session, user: User, chat_id: uuid.UUID) -> dict:
    chat, me = _membership(db, user, chat_id)
    return chat_item(chat, me, member_rows(db, [chat.id])[chat.id], 0, None)


def get_messages(db: Session, user: User, chat_id: uuid.UUID, after_seq: int | None, before_seq: int | None,
                 limit: int, now: datetime | None = None) -> dict:
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id)
    stmt = (select(ChatMessage, func.coalesce(User.username, ChatMessage.remote_sender)).outerjoin(User, User.id == ChatMessage.sender_id)
            .where(ChatMessage.chat_id == chat.id, ChatMessage.seq > me.joined_seq, ChatMessage.deleted_at.is_(None), _alive(now)))
    if after_seq is not None:
        stmt = stmt.where(ChatMessage.seq > after_seq).order_by(ChatMessage.seq.asc())
    else:
        if before_seq is not None:
            stmt = stmt.where(ChatMessage.seq < before_seq)
        stmt = stmt.order_by(ChatMessage.seq.desc())
    rows = list(db.execute(stmt.limit(limit + 1)))
    more = len(rows) > limit
    rows = rows[:limit]
    if after_seq is None:
        rows.reverse()
    blobs: dict[uuid.UUID, list[uuid.UUID]] = {}
    if rows:
        for mid, bid in db.execute(select(ChatBlob.message_id, ChatBlob.id).where(ChatBlob.message_id.in_([m.id for m, _ in rows]))):
            blobs.setdefault(mid, []).append(bid)
    deleted = list(db.scalars(select(ChatMessage.seq).where(
        ChatMessage.chat_id == chat.id, ChatMessage.seq > me.joined_seq, ChatMessage.deleted_at.is_not(None)).order_by(ChatMessage.seq).limit(2000)))
    from app.federation import status as fed_status
    delivery = fed_status.for_chat(db, [m.id for m, _ in rows if m.sender_id == user.id]) if db.get(ChatRemote, chat.id) else {}
    return {"items": [_msg_item(m, s, blobs.get(m.id), delivery.get(m.id)) for m, s in rows], "has_more": more, "deleted_seqs": deleted}


# ---- sending, deleting, reading --------------------------------------------------------------------------


def send_message(db: Session, settings: Settings, user: User, chat_id: uuid.UUID, ciphertext: str, members_version: int,
                 blob_ids: list[uuid.UUID], now: datetime | None = None, ttl: int | None = None, client_id: str | None = None) -> dict:
    """`ttl` is an optional timer for this one message. It may only be shorter than the chat's timer, never longer.
    `client_id` makes the call idempotent: a retry of a request that already succeeded returns the stored message and
    creates nothing (the chat row is locked, so two simultaneous retries cannot both insert)."""
    now = now or utcnow()
    raw = _armored(ciphertext, settings.chat_max_message_bytes)
    if ttl is not None and ttl not in TTL_CHOICES:
        raise Invalid("Unsupported timer")
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.send_policy == "admins" and me.role != "admin":
        raise Forbidden("Only group admins can write in this group")
    if client_id:
        prior = db.scalar(select(ChatMessage).where(ChatMessage.chat_id == chat.id, ChatMessage.sender_id == user.id, ChatMessage.client_id == client_id))
        if prior is not None:
            blob_ids_prior = list(db.scalars(select(ChatBlob.id).where(ChatBlob.message_id == prior.id)))
            return _msg_item(prior, user.username, blob_ids_prior)
    if ttl is not None and chat.ttl_seconds and ttl > chat.ttl_seconds:
        raise Invalid("A message cannot outlive the chat's timer")
    ttl = ttl or chat.ttl_seconds
    if chat.members_version != members_version:
        raise MembersChanged(chat.members_version)
    _limit(db, f"chatmsg:m:{user.id}", settings.chat_send_per_minute, 60, now)
    others = db.scalar(select(func.count()).select_from(ChatMember).where(ChatMember.chat_id == chat.id, ChatMember.user_id != user.id))
    remote = db.get(ChatRemote, chat.id)
    if not others and remote is None:
        raise Invalid("There is nobody else in this chat")
    if remote is not None:
        if len(set(blob_ids)) > settings.federation_max_attachments:
            raise Invalid(f"At most {settings.federation_max_attachments} attachments can be sent to another server per message")
        peer = db.scalar(select(RemoteServer).where(RemoteServer.onion == remote.server))
        if peer is None or peer.status != "trusted":
            raise Invalid("This server is not connected to that remote server")
        queued = db.scalar(select(func.count()).select_from(FederationJob).where(FederationJob.server == remote.server, FederationJob.status.in_(("queued", "sending"))))
        if queued >= settings.federation_max_queue_per_server:
            raise Invalid("Too many messages are waiting for that server. Try again later.")
    blob_ids = list(dict.fromkeys(blob_ids))
    blobs = list(db.scalars(select(ChatBlob).where(ChatBlob.id.in_(blob_ids)))) if blob_ids else []
    if len(blobs) != len(blob_ids) or any(b.chat_id != chat.id or b.uploader_id != user.id or b.message_id is not None for b in blobs):
        raise Invalid("Unknown attachment")
    chat.last_seq += 1
    msg = ChatMessage(chat_id=chat.id, seq=chat.last_seq, sender_id=user.id, ciphertext=raw, size_bytes=len(raw), created_at=now,
                      expires_at=now + timedelta(seconds=ttl) if ttl else None, client_id=client_id)
    db.add(msg)
    try:
        db.flush()
    except IntegrityError:
        # Two identical retries raced (SQLite has no row locks): the other one won. Return what it stored.
        db.rollback()
        prior = db.scalar(select(ChatMessage).where(ChatMessage.chat_id == chat_id, ChatMessage.sender_id == user.id, ChatMessage.client_id == client_id)) if client_id else None
        if prior is None:
            raise
        return _msg_item(prior, user.username, list(db.scalars(select(ChatBlob.id).where(ChatBlob.message_id == prior.id))))
    for b in blobs:
        b.message_id = msg.id
    if remote is not None:       # durable job: the federation worker delivers it; the local copy is stored either way
        name = remote.address.split("@")[0]
        db.add(FederationJob(chat_message_id=msg.id, server=remote.server, recipients=json.dumps([name]), status="queued", next_attempt_at=now,
                             created_at=now, updated_at=now))
    me.last_read_seq = chat.last_seq
    db.execute(update(ChatMember).where(ChatMember.chat_id == chat.id).values(hidden=False))
    _touch(chat, now)
    db.commit()
    return _msg_item(msg, user.username, [b.id for b in blobs])


def delete_message(db: Session, user: User, chat_id: uuid.UUID, seq: int, now: datetime | None = None) -> None:
    """The sender removes the stored ciphertext (and attachments) for everyone. Other people's copies already
    decrypted in their browsers cannot be recalled."""
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    msg = db.scalar(select(ChatMessage).where(ChatMessage.chat_id == chat.id, ChatMessage.seq == seq))
    if msg is None or msg.sender_id != user.id or msg.seq <= me.joined_seq:
        raise NotFound
    db.execute(delete(ChatBlob).where(ChatBlob.message_id == msg.id))
    msg.ciphertext, msg.size_bytes, msg.deleted_at = None, 0, now
    _touch(chat, now)
    db.commit()


def mark_read(db: Session, user: User, chat_id: uuid.UUID, upto_seq: int, now: datetime | None = None) -> None:
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    target = min(max(upto_seq, 0), chat.last_seq)
    if target > me.last_read_seq:
        me.last_read_seq = target
        _touch(chat, now)
        db.commit()


def set_ttl(db: Session, user: User, chat_id: uuid.UUID, ttl: int | None, now: datetime | None = None) -> None:
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    if ttl is not None and ttl not in TTL_CHOICES:
        raise Invalid("Unsupported timer")
    if chat.kind == "group" and me.role != "admin":
        raise Forbidden("Only group admins can change the timer")
    chat.ttl_seconds = ttl
    _touch(chat, now)
    db.commit()


def hide_chat(db: Session, user: User, chat_id: uuid.UUID, now: datetime | None = None) -> None:
    """Direct chat: clear my history and hide it (the other person keeps theirs). Groups use remove_member (leave)."""
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.kind != "direct":
        raise Invalid("Leave the group instead")
    me.hidden, me.joined_seq, me.last_read_seq = True, chat.last_seq, chat.last_seq
    db.commit()


# ---- group membership ------------------------------------------------------------------------------------


def add_members(db: Session, settings: Settings, user: User, chat_id: uuid.UUID, names: list[str], members_version: int,
                meta_ciphertext: str, now: datetime | None = None) -> None:
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.kind != "group":
        raise Invalid("Only groups have members to add")
    if me.role != "admin":
        raise Forbidden("Only group admins can add members")
    if chat.members_version != members_version:
        raise MembersChanged(chat.members_version)
    existing = set(db.scalars(select(ChatMember.user_id).where(ChatMember.chat_id == chat.id)))
    new = [u for u in _lookup(db, names) if u.id not in existing]
    if not new:
        raise Invalid("Those people are already members")
    if len(existing) + len(new) > settings.chat_max_members:
        raise Invalid(f"A group can have at most {settings.chat_max_members} members")
    _check_keys(db, new)
    _refuse_invites_only(new)
    chat.meta_ciphertext = _armored(meta_ciphertext, settings.chat_max_message_bytes)   # re-encrypted so newcomers read the title
    db.add_all([ChatMember(chat_id=chat.id, user_id=u.id, role="member", joined_seq=chat.last_seq) for u in new])
    chat.members_version += 1
    _touch(chat, now)
    db.commit()


def set_meta(db: Session, settings: Settings, user: User, chat_id: uuid.UUID, members_version: int, meta_ciphertext: str,
             now: datetime | None = None) -> None:
    """Rename a group: admins replace the encrypted title. It must be encrypted to the current members, so a stale
    membership version is refused (the client re-encrypts and retries)."""
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.kind != "group":
        raise Invalid("Only groups have a name")
    if me.role != "admin":
        raise Forbidden("Only group admins can rename the group")
    if chat.members_version != members_version:
        raise MembersChanged(chat.members_version)
    chat.meta_ciphertext = _armored(meta_ciphertext, settings.chat_max_message_bytes)
    _touch(chat, now)
    db.commit()


def set_role(db: Session, user: User, chat_id: uuid.UUID, username: str, role: str, now: datetime | None = None) -> None:
    """Admins can make another member an admin. Demotion is only voluntary (you step down yourself, and only when
    another admin remains), so one admin can never lock another out."""
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.kind != "group":
        raise Invalid("Only groups have admins")
    if role not in ("admin", "member"):
        raise Invalid("Unknown role")
    if me.role != "admin":
        raise Forbidden("Only group admins can change roles")
    target_name = policy.normalize_username(username)
    target = db.scalar(select(ChatMember).join(User, User.id == ChatMember.user_id)
                       .where(ChatMember.chat_id == chat.id, User.username == target_name))
    if target is None:
        raise NotFound
    if role == "member":
        if target.user_id != user.id:
            raise Forbidden("You can only step down yourself")
        admins = db.scalar(select(func.count()).select_from(ChatMember).where(ChatMember.chat_id == chat.id, ChatMember.role == "admin"))
        if admins < 2:
            raise Invalid("Make someone else an admin first")
    if target.role != role:
        target.role = role
        _touch(chat, now)
        db.commit()


def remove_member(db: Session, user: User, chat_id: uuid.UUID, username: str, members_version: int | None,
                  now: datetime | None = None) -> None:
    """Admins remove others; anyone can remove themselves (leave)."""
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.kind != "group":
        raise Invalid("Not a group")
    target_name = policy.normalize_username(username)
    leaving = target_name == user.username
    if not leaving:
        if me.role != "admin":
            raise Forbidden("Only group admins can remove members")
        if members_version is None or chat.members_version != members_version:
            raise MembersChanged(chat.members_version)
    target = db.scalar(select(ChatMember).join(User, User.id == ChatMember.user_id)
                       .where(ChatMember.chat_id == chat.id, User.username == target_name))
    if target is None:
        raise NotFound
    _drop_member(db, chat, target, now)
    db.commit()


def _drop_member(db: Session, chat: Chat, member: ChatMember, now: datetime) -> None:
    db.delete(member)
    db.flush()
    remaining = list(db.scalars(select(ChatMember).where(ChatMember.chat_id == chat.id).order_by(ChatMember.joined_at)))
    if not remaining:
        _delete_chat(db, chat)
        return
    if chat.kind == "group" and not any(m.role == "admin" for m in remaining):
        remaining[0].role = "admin"
    chat.members_version += 1
    _touch(chat, now)


def _delete_chat(db: Session, chat: Chat) -> None:
    db.execute(delete(ChatBlob).where(ChatBlob.chat_id == chat.id))
    db.execute(delete(ChatMessage).where(ChatMessage.chat_id == chat.id))
    db.execute(delete(ChatInvite).where(ChatInvite.chat_id == chat.id))
    db.delete(chat)


def on_account_deleted(db: Session, user_id: uuid.UUID, now: datetime | None = None) -> None:
    """Called inside delete_account's transaction. Remaining members get a new membership version, so nobody keeps
    encrypting to the deleted account's key."""
    now = now or utcnow()
    for chat in list(db.scalars(select(Chat).join(ChatMember, ChatMember.chat_id == Chat.id).where(ChatMember.user_id == user_id))):
        member = db.get(ChatMember, (chat.id, user_id))
        if member is not None:
            _drop_member(db, chat, member, now)
    db.execute(delete(ChatInvite).where((ChatInvite.invitee_id == user_id) | (ChatInvite.inviter_id == user_id)))
    db.execute(update(ChatMessage).where(ChatMessage.sender_id == user_id).values(sender_id=None))
    db.execute(update(ChatBlob).where(ChatBlob.uploader_id == user_id).values(uploader_id=None))


# ---- attachments -----------------------------------------------------------------------------------------


def upload_blob(db: Session, settings: Settings, user: User, chat_id: uuid.UUID, data: bytes, now: datetime | None = None) -> uuid.UUID:
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id)
    if not data or len(data) > settings.chat_max_blob_bytes:
        raise Invalid("Attachment is empty or too large")
    if not data[0] & 0x80:                       # every OpenPGP packet starts with a byte whose top bit is set
        raise Invalid("Attachment must be an OpenPGP message")
    pending = db.scalar(select(func.count()).select_from(ChatBlob).where(
        ChatBlob.uploader_id == user.id, ChatBlob.message_id.is_(None), ChatBlob.created_at > now - UNATTACHED_BLOB_TTL))
    if pending >= MAX_UNATTACHED_BLOBS:
        raise Limited(300)
    stored = db.scalar(select(func.coalesce(func.sum(ChatBlob.size_bytes), 0)).where(ChatBlob.uploader_id == user.id))
    if stored + len(data) > settings.chat_user_blob_quota_bytes:
        raise Invalid("Storage limit for attachments reached. Delete old messages with attachments, or wait for them to expire.")
    _limit(db, f"chatblob:d:{user.id}", settings.chat_blobs_per_day, 86400, now)
    blob = ChatBlob(chat_id=chat.id, uploader_id=user.id, data=data, size_bytes=len(data), created_at=now)
    db.add(blob)
    db.commit()
    return blob.id


def get_blob(db: Session, user: User, chat_id: uuid.UUID, blob_id: uuid.UUID, now: datetime | None = None) -> bytes:
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id)
    blob = db.get(ChatBlob, blob_id)
    if blob is None or blob.chat_id != chat.id:
        raise NotFound
    if blob.message_id is None:
        if blob.uploader_id != user.id:
            raise NotFound
        return blob.data
    msg = db.get(ChatMessage, blob.message_id)
    if msg is None or msg.seq <= me.joined_seq or (msg.expires_at is not None and msg.expires_at <= now):
        raise NotFound
    return blob.data


# ---- maintenance -----------------------------------------------------------------------------------------


def purge(db: Session, settings: Settings, now: datetime | None = None) -> dict:
    """Removes expired disappearing messages, old tombstones and abandoned uploads."""
    now = now or utcnow()
    expired = list(db.scalars(select(ChatMessage.id).where(ChatMessage.expires_at.is_not(None), ChatMessage.expires_at <= now)))
    old_tombs = list(db.scalars(select(ChatMessage.id).where(
        ChatMessage.deleted_at.is_not(None), ChatMessage.deleted_at < now - timedelta(days=settings.trash_purge_days))))
    ids = expired + old_tombs
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        db.execute(delete(ChatBlob).where(ChatBlob.message_id.in_(chunk)))
        db.execute(delete(ChatMessage).where(ChatMessage.id.in_(chunk)))
    orphans = db.execute(delete(ChatBlob).where(ChatBlob.message_id.is_(None), ChatBlob.created_at < now - UNATTACHED_BLOB_TTL)).rowcount
    orphans = (orphans or 0) + (db.execute(delete(FederationBlobIn).where(FederationBlobIn.created_at < now - UNATTACHED_BLOB_TTL)).rowcount or 0)
    db.execute(delete(ChatInvite).where(ChatInvite.created_at < now - INVITE_TTL))
    db.commit()
    return {"messages": len(expired), "tombstones": len(old_tombs), "blobs": orphans or 0}


def delivery_states(db: Session, user: User, chat_id: uuid.UUID, limit: int = 50) -> dict[str, str]:
    """State (by message number) of my latest messages in a chat with someone on another server (empty for ordinary chats)."""
    chat, _me = _membership(db, user, chat_id)
    if db.get(ChatRemote, chat.id) is None:
        return {}
    rows = list(db.execute(select(ChatMessage.id, ChatMessage.seq).where(
        ChatMessage.chat_id == chat.id, ChatMessage.sender_id == user.id, ChatMessage.deleted_at.is_(None)).order_by(ChatMessage.seq.desc()).limit(limit)))
    from app.federation import status as fed_status
    states = fed_status.for_chat(db, [i for i, _ in rows])
    return {str(seq): states.get(i, "queued") for i, seq in rows}


# ---- group permissions and invitations ----------------------------------------------------------------------

INVITE_TTL = timedelta(days=7)
MAX_PENDING_INVITES_PER_CHAT = 20
MAX_PENDING_INVITES_PER_USER = 50


def set_send_policy(db: Session, user: User, chat_id: uuid.UUID, policy_value: str, now: datetime | None = None) -> None:
    """Admins choose who may post: everyone, or only admins (an announcement group). The server enforces it on every send."""
    now = now or utcnow()
    if policy_value not in ("all", "admins"):
        raise Invalid("Unknown setting")
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.kind != "group":
        raise Invalid("Only groups have this setting")
    if me.role != "admin":
        raise Forbidden("Only group admins can change who may write")
    if chat.send_policy != policy_value:
        chat.send_policy = policy_value
        _touch(chat, now)
        db.commit()


def set_invites_only(db: Session, user: User, value: bool) -> None:
    user.invites_only = bool(value)
    db.commit()


def _invite_item(inv: ChatInvite, inviter: str, chat_id=None) -> dict:
    return {"id": str(inv.id), "chat_id": str(inv.chat_id), "inviter": inviter, "created_at": _iso(inv.created_at), "expires_at": _iso(inv.created_at + INVITE_TTL)}


def invite(db: Session, settings: Settings, user: User, chat_id: uuid.UUID, username: str, members_version: int, meta_ciphertext: str,
           now: datetime | None = None) -> dict:
    now = now or utcnow()
    raw = _armored(meta_ciphertext, settings.chat_max_message_bytes)
    chat, me = _membership(db, user, chat_id, lock=True)
    if chat.kind != "group":
        raise Invalid("Only groups have invitations")
    if me.role != "admin":
        raise Forbidden("Only group admins can invite people")
    if chat.members_version != members_version:
        raise MembersChanged(chat.members_version)
    _limit(db, f"chatinvite:{user.id}", settings.chat_new_per_hour, 3600, now)
    (target,) = _lookup(db, [username])
    if db.get(ChatMember, (chat.id, target.id)) is not None:
        raise Invalid("That person is already a member")
    if target.id == user.id:
        raise Invalid("You are already a member")
    _check_keys(db, [target])
    db.execute(delete(ChatInvite).where(ChatInvite.created_at < now - INVITE_TTL))
    if db.scalar(select(func.count()).select_from(ChatInvite).where(ChatInvite.chat_id == chat.id)) >= MAX_PENDING_INVITES_PER_CHAT:
        raise Invalid("This group has too many open invitations. Cancel some first.")
    if db.scalar(select(func.count()).select_from(ChatInvite).where(ChatInvite.invitee_id == target.id)) >= MAX_PENDING_INVITES_PER_USER:
        raise Invalid("That person has too many open invitations.")
    members = db.scalar(select(func.count()).select_from(ChatMember).where(ChatMember.chat_id == chat.id))
    if members + 1 > settings.chat_max_members:
        raise Invalid(f"A group can have at most {settings.chat_max_members} members")
    old = db.scalar(select(ChatInvite).where(ChatInvite.chat_id == chat.id, ChatInvite.invitee_id == target.id))
    if old is not None:
        db.delete(old)
        db.flush()
    inv = ChatInvite(chat_id=chat.id, invitee_id=target.id, inviter_id=user.id, members_version=members_version, meta_ciphertext=raw, created_at=now)
    db.add(inv)
    db.commit()
    return _invite_item(inv, user.username)


def my_invites(db: Session, user: User, now: datetime | None = None) -> list[dict]:
    now = now or utcnow()
    rows = db.execute(select(ChatInvite, User.username).join(User, User.id == ChatInvite.inviter_id)
                      .where(ChatInvite.invitee_id == user.id, ChatInvite.created_at >= now - INVITE_TTL).order_by(ChatInvite.created_at))
    return [_invite_item(i, name) for i, name in rows]


def chat_invites(db: Session, user: User, chat_id: uuid.UUID, now: datetime | None = None) -> list[dict]:
    now = now or utcnow()
    chat, me = _membership(db, user, chat_id)
    if me.role != "admin":
        raise Forbidden("Only group admins can see invitations")
    rows = db.execute(select(ChatInvite, User.username).join(User, User.id == ChatInvite.invitee_id)
                      .where(ChatInvite.chat_id == chat.id, ChatInvite.created_at >= now - INVITE_TTL).order_by(ChatInvite.created_at))
    return [{"id": str(i.id), "invitee": name, "created_at": _iso(i.created_at), "current": i.members_version == chat.members_version} for i, name in rows]


def cancel_invite(db: Session, user: User, chat_id: uuid.UUID, invite_id: uuid.UUID) -> None:
    chat, me = _membership(db, user, chat_id)
    if me.role != "admin":
        raise Forbidden("Only group admins can cancel invitations")
    inv = db.get(ChatInvite, invite_id)
    if inv is None or inv.chat_id != chat.id:
        raise NotFound
    db.delete(inv)
    db.commit()


def decline_invite(db: Session, user: User, invite_id: uuid.UUID) -> None:
    inv = db.get(ChatInvite, invite_id)
    if inv is None or inv.invitee_id != user.id:
        raise NotFound
    db.delete(inv)
    db.commit()


def accept_invite(db: Session, settings: Settings, user: User, invite_id: uuid.UUID, now: datetime | None = None) -> uuid.UUID:
    """Joins the group. The group's encrypted details were prepared for exactly this membership, so if anyone joined or left since,
    the invitation is void (an admin has to invite again): otherwise the new member could not read them, or a removed person could."""
    now = now or utcnow()
    inv = db.get(ChatInvite, invite_id)
    if inv is None or inv.invitee_id != user.id or inv.created_at < now - INVITE_TTL:
        raise NotFound
    chat = db.scalar(select(Chat).where(Chat.id == inv.chat_id).with_for_update())
    if chat is None:
        raise NotFound
    if chat.members_version != inv.members_version:
        db.delete(inv)
        db.commit()
        raise Invalid("The group changed since you were invited. Ask an admin to invite you again.")
    if db.get(ChatMember, (chat.id, user.id)) is not None:
        db.delete(inv)
        db.commit()
        raise Invalid("You are already in this group")
    count = db.scalar(select(func.count()).select_from(ChatMember).where(ChatMember.chat_id == chat.id))
    if count + 1 > settings.chat_max_members:
        raise Invalid(f"A group can have at most {settings.chat_max_members} members")
    _check_keys(db, [user])
    chat.meta_ciphertext = inv.meta_ciphertext
    db.add(ChatMember(chat_id=chat.id, user_id=user.id, role="member", joined_seq=chat.last_seq))
    chat.members_version += 1
    _touch(chat, now)
    db.delete(inv)
    db.commit()
    return chat.id
