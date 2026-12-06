"""Chat API. Opaque ciphertext in, opaque ciphertext out; membership and ownership are enforced in the service."""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import AuthContext, authenticate, current_auth, get_db, require_csrf
from app.models import ChatInvite, ChatMember, utcnow
from app.routes.auth import Strict
from app.services import chat as svc
from app.services import scheduled

router = APIRouter(prefix="/api/chats", tags=["chats"])
MAX_WAITERS_PER_USER = 4


class NewChatIn(Strict):
    kind: str = Field(pattern="^(direct|group)$")
    username: str | None = Field(default=None, max_length=140)       # `name` or `name@server.onion`
    members: list[str] = Field(default_factory=list, max_length=100)
    meta_ciphertext: str | None = Field(default=None, max_length=100_000)


class SendIn(Strict):
    ciphertext: str = Field(max_length=200_000)
    members_version: int = Field(ge=0)
    blob_ids: list[uuid.UUID] = Field(default_factory=list, max_length=10)
    ttl_seconds: int | None = Field(default=None, gt=0)        # timer for this message only (never longer than the chat's)
    client_id: uuid.UUID | None = None                         # chosen by the sender; a retried request is stored once


class ReadIn(Strict):
    upto_seq: int = Field(ge=0)


class TtlIn(Strict):
    ttl_seconds: int | None = None


class MetaIn(Strict):
    meta_ciphertext: str = Field(max_length=100_000)
    members_version: int = Field(ge=0)


class RoleIn(Strict):
    role: str = Field(pattern="^(admin|member)$")


class AddMembersIn(Strict):
    usernames: list[str] = Field(min_length=1, max_length=100)
    members_version: int = Field(ge=0)
    meta_ciphertext: str = Field(max_length=100_000)


class PolicyIn(Strict):
    send_policy: str = Field(pattern="^(all|admins)$")


class InviteIn(Strict):
    username: str = Field(max_length=140)
    members_version: int = Field(ge=0)
    meta_ciphertext: str = Field(max_length=100_000)


class InvitesOnlyIn(Strict):
    invites_only: bool


def _fail(e: Exception) -> HTTPException:
    if isinstance(e, svc.NotFound):
        return HTTPException(404, "Not found")
    if isinstance(e, svc.Forbidden):
        return HTTPException(403, str(e))
    if isinstance(e, svc.MembersChanged):
        return HTTPException(409, "members_changed")
    if isinstance(e, svc.MissingKey):
        return HTTPException(409, str(e))
    if isinstance(e, svc.UnknownUsers):
        return HTTPException(404, f"Unknown user(s): {e}")
    if isinstance(e, svc.Limited):
        return HTTPException(429, "Too many requests. Try again later.", headers={"Retry-After": str(e.retry_after)})
    return HTTPException(422, str(e))


def _member_ids(db: Session, chat_id: uuid.UUID) -> list[uuid.UUID]:
    return list(db.scalars(select(ChatMember.user_id).where(ChatMember.chat_id == chat_id)))


def _notify(request: Request, user_ids: list[uuid.UUID], full: bool = False) -> None:
    wake_users(request.app, user_ids, full)


def wake_users(app, user_ids: list[uuid.UUID], full: bool = False) -> None:
    """Wakes long-polling clients in this process. `full` tells them to re-read their whole chat list (a chat vanished).
    Called from a worker thread by the federation endpoint, so asyncio events are set thread-safely when a loop is known."""
    waiters = app.state.chat_waiters
    for uid in user_ids:
        for ev in list(waiters.get(uid, ())):
            if full:
                ev.full = True
            loop = getattr(ev, "loop", None)
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(ev.set)
            else:
                ev.set()
    app.state.chat_bus.publish(user_ids, full)          # other processes (PostgreSQL only; a no-op otherwise)


def _after(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.removesuffix("Z")).replace(tzinfo=None)
    except ValueError:
        raise HTTPException(400, "Invalid cursor") from None


@router.post("", status_code=201)
def create(body: NewChatIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    st = request.app.state
    try:
        if body.kind == "direct":
            if not body.username:
                raise HTTPException(422, "username required")
            chat = svc.create_direct(db, st.settings, auth.user, body.username)
        else:
            if not body.meta_ciphertext:
                raise HTTPException(422, "meta_ciphertext required for groups")
            chat = svc.create_group(db, st.settings, auth.user, body.members, body.meta_ciphertext)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat.id))
    return svc.get_chat(db, auth.user, chat.id)


@router.get("")
async def updates(request: Request, after: str | None = Query(None, max_length=40), wait: int = Query(0, ge=0, le=25)) -> dict:
    """Chats changed since `after`. With `wait`, holds the request open (long poll) until something changes.
    No database session is held while waiting."""
    st = request.app.state
    after_dt = _after(after)
    started = utcnow()

    def query() -> tuple[uuid.UUID, list[dict]]:
        db = st.session_factory()
        try:
            auth = authenticate(request, db)
            return auth.user.id, svc.list_chats(db, auth.user, after_dt, overlap=(wait == 0))
        finally:
            db.close()

    uid, items = await run_in_threadpool(query)
    if items or wait == 0:
        return {"items": items, "cursor": svc._iso(started)}
    waiters: dict = st.chat_waiters
    mine = waiters.setdefault(uid, set())
    if len(mine) >= MAX_WAITERS_PER_USER:
        raise HTTPException(429, "Too many open connections", headers={"Retry-After": "5"})
    ev = asyncio.Event()
    loop = asyncio.get_running_loop()
    ev.loop = loop            # lets a worker thread wake this connection thread-safely
    mine.add(ev)
    st.chat_bus.ensure_started(loop)
    deadline = loop.time() + wait
    try:
        while loop.time() < deadline and not st.shutting_down:
            try:
                await asyncio.wait_for(ev.wait(), min(max(st.settings.chat_poll_recheck_seconds, 30.0) if st.chat_bus.healthy else st.settings.chat_poll_recheck_seconds, max(0.1, deadline - loop.time())))
            except asyncio.TimeoutError:
                pass
            ev.clear()
            if await request.is_disconnected():
                break
            if getattr(ev, "full", False):
                return {"items": [], "cursor": svc._iso(started), "full": True}
            _, items = await run_in_threadpool(query)
            if items:
                break
    finally:
        mine.discard(ev)
        if not mine:
            waiters.pop(uid, None)
    return {"items": items, "cursor": svc._iso(started)}


@router.get("/invites")
def my_invites(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    return {"items": svc.my_invites(db, auth.user), "invites_only": bool(auth.user.invites_only)}


@router.put("/invites-only", status_code=204)
def set_invites_only(body: InvitesOnlyIn, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    svc.set_invites_only(db, auth.user, body.invites_only)
    return Response(status_code=204)


@router.post("/invites/{invite_id}/accept")
def accept_invite(invite_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        chat_id = svc.accept_invite(db, request.app.state.settings, auth.user, invite_id)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return {"chat_id": str(chat_id)}


@router.delete("/invites/{invite_id}", status_code=204)
def decline_invite(invite_id: uuid.UUID, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.decline_invite(db, auth.user, invite_id)
    except svc.ChatError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.get("/{chat_id}")
def get_chat(chat_id: uuid.UUID, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.get_chat(db, auth.user, chat_id)
    except svc.ChatError as e:
        raise _fail(e) from None


@router.get("/{chat_id}/messages")
def messages(chat_id: uuid.UUID, after_seq: int | None = Query(None, ge=0), before_seq: int | None = Query(None, ge=0),
             limit: int = Query(40, ge=1, le=100), auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.get_messages(db, auth.user, chat_id, after_seq, before_seq, limit)
    except svc.ChatError as e:
        raise _fail(e) from None


@router.get("/{chat_id}/delivery")
def delivery(chat_id: uuid.UUID, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    """{message number: queued|retrying|delivered|not_accepted|failed} for my latest messages in a chat with someone on another server."""
    try:
        return {"states": svc.delivery_states(db, auth.user, chat_id)}
    except svc.ChatError as e:
        raise _fail(e) from None


@router.post("/{chat_id}/messages", status_code=201)
def send(chat_id: uuid.UUID, body: SendIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        item = svc.send_message(db, request.app.state.settings, auth.user, chat_id, body.ciphertext, body.members_version, body.blob_ids, ttl=body.ttl_seconds,
                               client_id=str(body.client_id) if body.client_id else None)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return item


class ScheduleChatIn(Strict):
    ciphertext: str = Field(max_length=200_000)
    members_version: int = Field(ge=0)
    ttl_seconds: int | None = Field(default=None, gt=0)
    client_id: uuid.UUID
    deliver_at: datetime


@router.post("/{chat_id}/scheduled", status_code=201)
def schedule_message(chat_id: uuid.UUID, body: ScheduleChatIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    when = body.deliver_at.astimezone(timezone.utc).replace(tzinfo=None) if body.deliver_at.tzinfo is not None else body.deliver_at
    try:
        return scheduled.create_chat(db, request.app.state.settings, auth.user, chat_id, body.ciphertext, body.members_version, body.ttl_seconds,
                                     str(body.client_id), when)
    except svc.ChatError as e:
        raise _fail(e) from None
    except scheduled.ScheduleError as e:
        raise HTTPException(422, str(e)) from None


@router.get("/{chat_id}/scheduled")
def list_scheduled_messages(chat_id: uuid.UUID, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    try:
        return {"items": scheduled.chat_listing(db, auth.user, chat_id)}
    except svc.ChatError as e:
        raise _fail(e) from None


@router.delete("/{chat_id}/scheduled/{sched_id}")
def cancel_scheduled_message(chat_id: uuid.UUID, sched_id: uuid.UUID, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    if not scheduled.cancel_chat(db, auth.user, chat_id, sched_id):
        raise HTTPException(404, "Nothing to cancel (it may already have been sent).")
    return {"result": "cancelled"}


@router.delete("/{chat_id}/messages/{seq}", status_code=204)
def delete_message(chat_id: uuid.UUID, seq: int, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.delete_message(db, auth.user, chat_id, seq)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return Response(status_code=204)


@router.post("/{chat_id}/read", status_code=204)
def read(chat_id: uuid.UUID, body: ReadIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.mark_read(db, auth.user, chat_id, body.upto_seq)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return Response(status_code=204)


@router.put("/{chat_id}/ttl", status_code=204)
def ttl(chat_id: uuid.UUID, body: TtlIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.set_ttl(db, auth.user, chat_id, body.ttl_seconds)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return Response(status_code=204)


@router.post("/{chat_id}/hide", status_code=204)
def hide(chat_id: uuid.UUID, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.hide_chat(db, auth.user, chat_id)
    except svc.ChatError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.post("/{chat_id}/members", status_code=204)
def add_members(chat_id: uuid.UUID, body: AddMembersIn, request: Request, auth: AuthContext = Depends(require_csrf),
                db: Session = Depends(get_db)) -> Response:
    try:
        svc.add_members(db, request.app.state.settings, auth.user, chat_id, body.usernames, body.members_version, body.meta_ciphertext)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return Response(status_code=204)


@router.put("/{chat_id}/policy", status_code=204)
def change_policy(chat_id: uuid.UUID, body: PolicyIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.set_send_policy(db, auth.user, chat_id, body.send_policy)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return Response(status_code=204)


@router.post("/{chat_id}/invites", status_code=201)
def invite_member(chat_id: uuid.UUID, body: InviteIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        item = svc.invite(db, request.app.state.settings, auth.user, chat_id, body.username, body.members_version, body.meta_ciphertext)
    except svc.ChatError as e:
        raise _fail(e) from None
    inv = db.get(ChatInvite, uuid.UUID(item["id"]))
    if inv is not None:
        _notify(request, [inv.invitee_id])          # wakes their chat list, which also re-reads invitations
    return item


@router.get("/{chat_id}/invites")
def chat_invites(chat_id: uuid.UUID, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    try:
        return {"items": svc.chat_invites(db, auth.user, chat_id)}
    except svc.ChatError as e:
        raise _fail(e) from None


@router.delete("/{chat_id}/invites/{invite_id}", status_code=204)
def cancel_invite(chat_id: uuid.UUID, invite_id: uuid.UUID, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.cancel_invite(db, auth.user, chat_id, invite_id)
    except svc.ChatError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.put("/{chat_id}/meta", status_code=204)
def rename(chat_id: uuid.UUID, body: MetaIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.set_meta(db, request.app.state.settings, auth.user, chat_id, body.members_version, body.meta_ciphertext)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return Response(status_code=204)


@router.put("/{chat_id}/members/{username}/role", status_code=204)
def change_role(chat_id: uuid.UUID, username: str, body: RoleIn, request: Request, auth: AuthContext = Depends(require_csrf),
                db: Session = Depends(get_db)) -> Response:
    try:
        svc.set_role(db, auth.user, chat_id, username, body.role)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, _member_ids(db, chat_id))
    return Response(status_code=204)


@router.delete("/{chat_id}/members/{username}", status_code=204)
def remove_member(chat_id: uuid.UUID, username: str, request: Request, members_version: int | None = Query(None, ge=0),
                  auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    before = _member_ids(db, chat_id)           # the removed person is told too
    try:
        svc.remove_member(db, auth.user, chat_id, username, members_version)
    except svc.ChatError as e:
        raise _fail(e) from None
    _notify(request, before, full=True)
    return Response(status_code=204)


@router.post("/{chat_id}/blobs", status_code=201)
async def upload_blob(chat_id: uuid.UUID, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    data = await request.body()                 # size already capped by the body-size middleware for this path
    try:
        bid = await run_in_threadpool(svc.upload_blob, db, request.app.state.settings, auth.user, chat_id, data)
    except svc.ChatError as e:
        raise _fail(e) from None
    return {"id": str(bid)}


@router.get("/{chat_id}/blobs/{blob_id}")
def download_blob(chat_id: uuid.UUID, blob_id: uuid.UUID, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> Response:
    try:
        data = svc.get_blob(db, auth.user, chat_id, blob_id)
    except svc.ChatError as e:
        raise _fail(e) from None
    return Response(content=data, media_type="application/octet-stream")
