"""Receiving a delivery from a trusted server. Everything in the body is untrusted input: it is validated strictly, the sender
name can only ever be shown as `name@<the server that signed the request>`, and message content is stored as opaque ciphertext."""
from __future__ import annotations

import json
import uuid

from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import ChatBlob, ChatMember, ChatMessage, FederationBlobIn, FederationReceipt, Folder, Message, MessageRecipient, User, UserKey
from app.models.base import utcnow
from app.security import policy, ratelimit
from app.services import mailbox


class Delivery(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    v: int = Field(ge=1, le=1)
    message_id: str = Field(min_length=36, max_length=36)
    sender: str = Field(min_length=1, max_length=64)
    recipients: list[str] = Field(min_length=1, max_length=100)
    ciphertext: str = Field(max_length=700_000)

    @field_validator("message_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        return str(uuid.UUID(v))

    @field_validator("sender")
    @classmethod
    def _sender(cls, v: str) -> str:
        v = policy.normalize_username(v)
        if not policy.USERNAME_RE.match(v):
            raise ValueError("bad sender")
        return v


class RateLimited(Exception):
    pass


class MissingBlob(Exception):
    """A referenced attachment has not arrived (yet). The sender retries the whole job, which uploads it again."""


def store_blob(db: Session, settings: Settings, sender_server: str, blob_id: str, data: bytes) -> str:
    """Stage one encrypted attachment. Idempotent per (server, id). Only checks what the server can check: size, OpenPGP framing, quotas."""
    blob_id = str(uuid.UUID(blob_id))
    if not data or len(data) > settings.chat_max_blob_bytes or not data[0] & 0x80:
        raise ValueError("bad blob")
    if db.get(FederationBlobIn, (sender_server, blob_id)) is not None:
        return "ok"
    if not ratelimit.hit(db, f"fed:in:blob:{sender_server}", settings.federation_in_per_hour, 3600):
        db.commit()
        raise RateLimited
    staged = db.scalar(select(func.count()).select_from(FederationBlobIn).where(FederationBlobIn.sender == sender_server))
    if staged >= settings.federation_staged_blobs_per_sender:
        db.commit()
        raise RateLimited
    db.add(FederationBlobIn(sender=sender_server, blob_id=blob_id, data=data, size_bytes=len(data)))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
    return "ok"


def receive(db: Session, settings: Settings, sender_server: str, d: Delivery) -> dict[str, str]:
    """Returns {recipient: accepted|unknown|no_key}. Safe to call twice with the same message id (the stored answer is returned)."""
    receipt = db.get(FederationReceipt, (sender_server, d.message_id))
    if receipt is not None:
        return json.loads(receipt.results)
    if not ratelimit.hit(db, f"fed:in:{sender_server}", settings.federation_in_per_hour, 3600):
        db.commit()
        raise RateLimited
    raw = mailbox.validate_ciphertext(d.ciphertext, settings)
    names = list(dict.fromkeys(policy.normalize_username(r) for r in d.recipients))[: settings.max_recipients]
    users = {u.username: u for u in db.scalars(select(User).where(User.username.in_(names), User.suspended_at.is_(None)))}
    keyed = set(db.scalars(select(UserKey.user_id).where(UserKey.is_active.is_(True), UserKey.user_id.in_([u.id for u in users.values()]))))
    results: dict[str, str] = {}
    accept = []
    for n in names:
        u = users.get(n)
        results[n] = "unknown" if u is None else "no_key" if u.id not in keyed else "accepted"
        if results[n] == "accepted":
            accept.append(u)
    if accept:
        inbox = {f.user_id: f.id for f in db.scalars(select(Folder).where(Folder.kind == "inbox", Folder.user_id.in_([u.id for u in accept])))}
        now = utcnow()
        msg = Message(sender_id=None, remote_sender=f"{d.sender}@{sender_server}", ciphertext=raw, size_bytes=len(raw), created_at=now)
        db.add(msg)
        db.flush()
        for u in accept:
            db.add(MessageRecipient(message_id=msg.id, recipient_id=u.id, folder_id=inbox[u.id], delivered_at=now))
    db.add(FederationReceipt(sender=sender_server, message_id=d.message_id, results=json.dumps(results, sort_keys=True)))
    try:
        db.commit()
    except IntegrityError:          # a concurrent duplicate won the race: answer from its receipt
        db.rollback()
        receipt = db.get(FederationReceipt, (sender_server, d.message_id))
        if receipt is None:
            raise
        return json.loads(receipt.results)
    return results


class ChatDelivery(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    v: int = Field(ge=1, le=1)
    message_id: str = Field(min_length=36, max_length=36)
    sender: str = Field(min_length=1, max_length=64)
    recipient: str = Field(min_length=1, max_length=64)
    ciphertext: str = Field(max_length=300_000)
    ttl: int | None = Field(default=None, ge=1, le=10_000_000)
    blobs: list[str] = Field(default_factory=list, max_length=10)       # ids of attachments uploaded to /federation/v1/blobs first

    @field_validator("blobs")
    @classmethod
    def _blobs(cls, v: list[str]) -> list[str]:
        return [str(uuid.UUID(x)) for x in v]

    @field_validator("message_id")
    @classmethod
    def _uuid(cls, v: str) -> str:
        return str(uuid.UUID(v))

    @field_validator("sender")
    @classmethod
    def _sender(cls, v: str) -> str:
        v = policy.normalize_username(v)
        if not policy.USERNAME_RE.match(v):
            raise ValueError("bad sender")
        return v


def receive_chat(db: Session, settings: Settings, sender_server: str, d: ChatDelivery, wake=None) -> dict[str, str]:
    """One chat message for one local user. Creates the conversation on first contact (shown as a chat with `name@server.onion`)."""
    from datetime import timedelta

    from app.services import chat as chat_svc
    receipt = db.get(FederationReceipt, (sender_server, d.message_id))
    if receipt is not None:
        return json.loads(receipt.results)
    if not ratelimit.hit(db, f"fed:in:{sender_server}", settings.federation_in_per_hour, 3600):
        db.commit()
        raise RateLimited
    name = policy.normalize_username(d.recipient)
    user = db.scalar(select(User).where(User.username == name, User.suspended_at.is_(None)))
    keyed = user is not None and db.scalar(select(UserKey.id).where(UserKey.user_id == user.id, UserKey.is_active.is_(True))) is not None
    result = "unknown" if user is None else "no_key" if not keyed else "accepted"
    staged = []
    if result == "accepted" and d.blobs:
        if len(set(d.blobs)) != len(d.blobs) or len(d.blobs) > settings.federation_max_attachments:
            raise ValueError("bad attachments")
        staged = [db.get(FederationBlobIn, (sender_server, b)) for b in d.blobs]
        if any(row is None for row in staged) or any(db.get(ChatBlob, uuid.UUID(b)) is not None for b in d.blobs):
            db.rollback()
            raise MissingBlob
    if result == "accepted":
        raw = chat_svc._armored(d.ciphertext, settings.chat_max_message_bytes)
        now = utcnow()
        full = f"{d.sender}@{sender_server}"
        chat = chat_svc.open_remote_chat(db, user, full, sender_server, now, hidden=True)
        chat = db.get(type(chat), chat.id, with_for_update=True)
        ttl = d.ttl if d.ttl in chat_svc.TTL_CHOICES else None
        ttl = min(filter(None, [ttl, chat.ttl_seconds]), default=None)
        chat.last_seq += 1
        cm = ChatMessage(chat_id=chat.id, seq=chat.last_seq, sender_id=None, remote_sender=full, ciphertext=raw, size_bytes=len(raw),
                         created_at=now, expires_at=now + timedelta(seconds=ttl) if ttl else None, client_id=d.message_id)
        db.add(cm)
        db.flush()
        for row in staged:       # the attachment keeps the sender's id: the signed message refers to it by that id
            db.add(ChatBlob(id=uuid.UUID(row.blob_id), chat_id=chat.id, uploader_id=None, message_id=cm.id, data=row.data,
                            size_bytes=row.size_bytes, created_at=now))
            db.delete(row)
        mine = db.get(ChatMember, (chat.id, user.id))
        mine.hidden = False
        chat_svc._touch(chat, now)
    results = {name: result}
    db.add(FederationReceipt(sender=sender_server, message_id=d.message_id, results=json.dumps(results, sort_keys=True)))
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        receipt = db.get(FederationReceipt, (sender_server, d.message_id))
        if receipt is None:
            raise
        return json.loads(receipt.results)
    if result == "accepted" and wake is not None:
        wake([user.id])
    return results
