"""Operator API. Account status, health and settings only. There is intentionally no route here that returns message
content, subjects, attachments, keys, contact lists or per-user activity, and a test walks every route to keep it so."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app.deps import AuthContext, get_db, require_admin, require_admin_csrf
from app.routes.auth import Strict
from app.services import admin as svc

router = APIRouter(prefix="/api/admin", tags=["admin"])


class RegistrationIn(Strict):
    open: bool


def _fail(e: svc.AdminError) -> HTTPException:
    if isinstance(e, svc.NotFound):
        return HTTPException(404, "Not found")
    return HTTPException(422, str(e))


@router.get("/overview")
def overview(request: Request, auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    return svc.overview(db, request.app.state)


@router.get("/users")
def users(q: str = Query("", max_length=32), limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0, le=100_000),
          auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    return svc.list_users(db, q, limit, offset)


@router.post("/users/{username}/suspend", status_code=204)
def suspend(username: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.suspend(db, auth.user, username)
    except svc.AdminError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.post("/users/{username}/unsuspend", status_code=204)
def unsuspend(username: str, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.unsuspend(db, auth.user, username)
    except svc.AdminError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.get("/events")
def events(limit: int = Query(100, ge=1, le=500), auth: AuthContext = Depends(require_admin), db: Session = Depends(get_db)) -> dict:
    return {"items": svc.events(db, limit)}


@router.put("/settings/registration", status_code=204)
def registration(body: RegistrationIn, auth: AuthContext = Depends(require_admin_csrf), db: Session = Depends(get_db)) -> Response:
    svc.set_registration(db, auth.user, body.open)
    return Response(status_code=204)
