from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import Field
from sqlalchemy.orm import Session

from app.deps import AuthContext, current_auth, get_db, require_csrf
from app.routes.auth import Strict
from app.services import mailbox as svc
from app.services import scheduled

router = APIRouter(prefix="/api", tags=["mailbox"])
Folder = Literal["inbox", "sent", "trash", "archive", "starred", "important", "spam"]


class SendIn(Strict):
    recipients: list[str] = Field(min_length=1, max_length=100)
    ciphertext: str = Field(max_length=700_000)


class ReadIn(Strict):
    is_read: bool


class FlagsIn(Strict):
    starred: bool | None = None
    archived: bool | None = None
    important: bool | None = None
    spam: bool | None = None


def _nf() -> HTTPException:
    return HTTPException(404, "Not found")


@router.post("/messages", status_code=201)
def send(body: SendIn, request: Request, auth: AuthContext = Depends(require_csrf),
         db: Session = Depends(get_db)) -> dict:
    st = request.app.state
    try:
        delivered = svc.send(db, st.settings, auth.user, body.recipients, body.ciphertext)
    except svc.InvalidMessage as e:
        raise HTTPException(422, str(e)) from None
    except svc.UnknownRecipients as e:
        raise HTTPException(404, f"Unknown recipient(s): {e}") from None
    except svc.MissingKey as e:
        raise HTTPException(409, str(e)) from None
    except svc.SendLimited as e:
        raise HTTPException(429, "Sending limit reached. Try again later.",
                            headers={"Retry-After": str(e.retry_after)}) from None
    if delivered.queued:          # remote recipients are queued, never reported as delivered before the peer confirms
        return {"status": "queued", "delivered_to": list(delivered), "queued_for": delivered.queued}
    return {"status": "delivered", "delivered_to": list(delivered)}


@router.get("/mailbox/{folder}")
def list_folder(folder: Folder, request: Request, cursor: str | None = Query(None, max_length=200),
                limit: int | None = Query(None, ge=1, le=200), auth: AuthContext = Depends(current_auth),
                db: Session = Depends(get_db)) -> dict:
    try:
        page = svc.list_folder(db, request.app.state.settings, auth.user, folder, cursor, limit)
    except svc.BadCursor:
        raise HTTPException(400, "Invalid cursor") from None
    out = {"items": page.items, "next_cursor": page.next_cursor}
    if page.unread is not None:
        out["unread"] = page.unread
    return out


@router.get("/mailbox/{folder}/{message_id}")
def get_message(folder: Folder, message_id: uuid.UUID, auth: AuthContext = Depends(current_auth),
                db: Session = Depends(get_db)) -> dict:
    try:
        return svc.get_message(db, auth.user, folder, message_id)
    except svc.NotFound:
        raise _nf() from None


@router.post("/mailbox/inbox/{message_id}/read", status_code=204)
def set_read(message_id: uuid.UUID, body: ReadIn, auth: AuthContext = Depends(require_csrf),
             db: Session = Depends(get_db)) -> Response:
    try:
        svc.set_read(db, auth.user, message_id, body.is_read)
    except svc.NotFound:
        raise _nf() from None
    return Response(status_code=204)


@router.post("/mailbox/inbox/{message_id}/flags", status_code=204)
def set_flags(message_id: uuid.UUID, body: FlagsIn, auth: AuthContext = Depends(require_csrf),
              db: Session = Depends(get_db)) -> Response:
    try:
        svc.set_flags(db, auth.user, message_id, body.starred, body.archived, body.important, body.spam)
    except svc.NotFound:
        raise _nf() from None
    return Response(status_code=204)


@router.get("/summary")
def summary(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    return svc.summary(db, auth.user)


@router.post("/mailbox/trash/{message_id}/restore", status_code=204)
def restore(message_id: uuid.UUID, auth: AuthContext = Depends(require_csrf),
            db: Session = Depends(get_db)) -> Response:
    try:
        svc.restore(db, auth.user, message_id)
    except svc.NotFound:
        raise _nf() from None
    return Response(status_code=204)


@router.delete("/mailbox/{folder}/{message_id}")
def delete_message(folder: Folder, message_id: uuid.UUID, auth: AuthContext = Depends(require_csrf),
                   db: Session = Depends(get_db)) -> dict:
    try:
        return {"result": svc.delete_message(db, auth.user, folder, message_id)}
    except svc.NotFound:
        raise _nf() from None


# ---- drafts (ciphertext encrypted to the author's own key; see services/mailbox.py) --------------------


class DraftIn(Strict):
    ciphertext: str = Field(max_length=700_000)


class LabelsIn(Strict):
    ciphertext: str = Field(max_length=700_000)
    base_version: int = Field(ge=0)


@router.get("/labels")
def get_labels(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    return svc.get_labels(db, auth.user)


@router.put("/labels")
def put_labels(body: LabelsIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.put_labels(db, request.app.state.settings, auth.user, body.ciphertext, body.base_version)
    except svc.LabelsConflict as e:
        raise HTTPException(409, f"Your labels changed elsewhere (version {e.current}). Reload and try again.") from None
    except svc.MailboxError as e:
        raise HTTPException(422, str(e)) from None


class ScheduleIn(Strict):
    recipients: list[str] = Field(min_length=1, max_length=100)
    ciphertext: str = Field(max_length=700_000)
    deliver_at: datetime


@router.post("/scheduled", status_code=201)
def schedule(body: ScheduleIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    when = body.deliver_at
    if when.tzinfo is not None:
        when = when.astimezone(timezone.utc).replace(tzinfo=None)
    try:
        return scheduled.create(db, request.app.state.settings, auth.user, body.recipients, body.ciphertext, when)
    except (scheduled.ScheduleError, svc.MailboxError) as e:
        raise HTTPException(422, str(e)) from None


@router.get("/scheduled")
def list_scheduled(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    return {"items": scheduled.listing(db, auth.user)}


@router.delete("/scheduled/{sched_id}")
def cancel_scheduled(sched_id: uuid.UUID, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    if not scheduled.cancel(db, auth.user, sched_id):
        raise HTTPException(404, "Nothing to cancel (it may already have been sent).")
    return {"result": "cancelled"}


@router.get("/docs/{kind}")
def get_doc(kind: str, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.get_doc(db, auth.user, kind)
    except svc.NotFound:
        raise HTTPException(404, "Unknown document") from None


@router.put("/docs/{kind}")
def put_doc(kind: str, body: LabelsIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.put_doc(db, request.app.state.settings, auth.user, kind, body.ciphertext, body.base_version)
    except svc.NotFound:
        raise HTTPException(404, "Unknown document") from None
    except svc.LabelsConflict as e:
        raise HTTPException(409, f"This changed elsewhere (version {e.current}). Reload and try again.") from None
    except svc.MailboxError as e:
        raise HTTPException(422, str(e)) from None


@router.get("/drafts")
def list_drafts(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    return svc.list_drafts(db, auth.user)


@router.get("/drafts/{draft_id}")
def get_draft(draft_id: uuid.UUID, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.get_draft(db, auth.user, draft_id)
    except svc.NotFound:
        raise _nf() from None


@router.post("/drafts", status_code=201)
def create_draft(body: DraftIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.create_draft(db, request.app.state.settings, auth.user, body.ciphertext)
    except svc.InvalidMessage as e:
        raise HTTPException(422, str(e)) from None
    except svc.TooManyDrafts:
        raise HTTPException(409, "You have too many drafts. Delete some first.") from None


@router.put("/drafts/{draft_id}")
def update_draft(draft_id: uuid.UUID, body: DraftIn, request: Request, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.update_draft(db, request.app.state.settings, auth.user, draft_id, body.ciphertext)
    except svc.InvalidMessage as e:
        raise HTTPException(422, str(e)) from None
    except svc.NotFound:
        raise _nf() from None


@router.delete("/drafts/{draft_id}", status_code=204)
def delete_draft(draft_id: uuid.UUID, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.delete_draft(db, auth.user, draft_id)
    except svc.NotFound:
        raise _nf() from None
    return Response(status_code=204)
