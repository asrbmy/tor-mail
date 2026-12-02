"""Administrator API. Account status, health, security events and settings only. There is intentionally no route here that
returns message content, subjects, attachments, keys, contact lists or per-user activity, and a test walks every route to
keep it so. Every route checks the caller's role on the server (see app.deps.require_perm)."""
from __future__ import annotations

from pydantic import Field
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app.deps import AuthContext, get_db, require_admin, require_perm
from app.routes.auth import Strict
from app.services import admin as svc
from app.services import auth as auth_svc
from app.services import audit

router = APIRouter(prefix="/api/admin", tags=["admin"])


class RegistrationIn(Strict):
    open: bool


class ConfirmIn(Strict):
    confirm: str
    password: str = Field(min_length=1, max_length=256)       # re-authentication: a stolen session alone cannot do this


class ReauthIn(Strict):
    password: str = Field(min_length=1, max_length=256)


def _reauth(request: Request, db: Session, auth: AuthContext, password: str) -> None:
    """Destructive actions need the administrator's own password again. It goes through the same throttled check as sign-in:
    after repeated wrong guesses the account is locked out for a growing time (429), and every failure is audited."""
    st = request.app.state
    try:
        auth_svc.verify_user_password(db, st.settings, st.secret, st.passwords, auth.user.username, password)
    except auth_svc.RateLimited as e:
        raise HTTPException(429, "Too many attempts. Try again later.", headers={"Retry-After": str(e.retry_after)}) from None
    except auth_svc.InvalidCredentials:
        audit.write(db, auth.user.username, svc.role_of(auth.user) or "none", "denied", "reauth", "denied", request.method)
        db.commit()
        raise HTTPException(403, "Password is incorrect.") from None


def _fail(e: svc.AdminError) -> HTTPException:
    if isinstance(e, svc.NotFound):
        return HTTPException(404, "Not found")
    return HTTPException(422, str(e))


@router.get("/me")
def me(auth: AuthContext = Depends(require_admin)) -> dict:
    return {"username": auth.user.username, "role": svc.role_of(auth.user), "permissions": svc.permissions_for(auth.user)}


@router.get("/overview")
def overview(request: Request, auth: AuthContext = Depends(require_perm("overview")), db: Session = Depends(get_db)) -> dict:
    data = svc.overview(db, request.app.state)
    if not svc.can(auth.user, "backups.view"):
        data["backups"] = None
    if not svc.can(auth.user, "releases.view"):
        data["release"] = None
    return data


@router.get("/health")
def health(request: Request, auth: AuthContext = Depends(require_perm("health")), db: Session = Depends(get_db)) -> dict:
    return svc.health(db, request.app.state)


@router.get("/delivery")
def delivery(request: Request, auth: AuthContext = Depends(require_perm("delivery.view")), db: Session = Depends(get_db)) -> dict:
    return svc.delivery(db, request.app.state)


@router.get("/backups")
def backups(request: Request, auth: AuthContext = Depends(require_perm("backups.view"))) -> dict:
    return svc.backups_view(request.app.state.settings)


@router.get("/releases")
def releases(request: Request, auth: AuthContext = Depends(require_perm("releases.view"))) -> dict:
    return svc.releases_view(request.app.state.settings)


@router.get("/users")
def users(q: str = Query("", max_length=32), status: str = Query("", pattern="^(|active|suspended|admin)$"), limit: int = Query(50, ge=1, le=100),
          offset: int = Query(0, ge=0, le=100_000), auth: AuthContext = Depends(require_perm("users.view")), db: Session = Depends(get_db)) -> dict:
    return svc.list_users(db, q, limit, offset, status)


@router.get("/users/{username}")
def user_detail(username: str, auth: AuthContext = Depends(require_perm("users.view")), db: Session = Depends(get_db)) -> dict:
    try:
        return svc.user_detail(db, username)
    except svc.AdminError as e:
        raise _fail(e) from None


@router.post("/users/{username}/suspend", status_code=204)
def suspend(username: str, auth: AuthContext = Depends(require_perm("users.suspend", write=True)), db: Session = Depends(get_db)) -> Response:
    try:
        svc.suspend(db, auth.user, username)
    except svc.AdminError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.post("/users/{username}/unsuspend", status_code=204)
def unsuspend(username: str, auth: AuthContext = Depends(require_perm("users.suspend", write=True)), db: Session = Depends(get_db)) -> Response:
    try:
        svc.unsuspend(db, auth.user, username)
    except svc.AdminError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.post("/users/{username}/revoke-sessions")
def revoke(username: str, auth: AuthContext = Depends(require_perm("users.revoke_sessions", write=True)), db: Session = Depends(get_db)) -> dict:
    try:
        return {"revoked": svc.revoke_sessions(db, auth.user, username)}
    except svc.AdminError as e:
        raise _fail(e) from None


@router.post("/users/{username}/delete", status_code=204)
def delete_user(username: str, body: ConfirmIn, request: Request, auth: AuthContext = Depends(require_perm("users.delete", write=True)),
                db: Session = Depends(get_db)) -> Response:
    _reauth(request, db, auth, body.password)
    try:
        svc.delete_user(db, auth.user, username, body.confirm)
    except svc.AdminError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.get("/events")
def events(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0, le=100_000), kind: str = Query("", max_length=40),
           auth: AuthContext = Depends(require_perm("security.view")), db: Session = Depends(get_db)) -> dict:
    return svc.events(db, limit, kind, offset)


@router.get("/errors")
def errors(limit: int = Query(100, ge=1, le=500), auth: AuthContext = Depends(require_perm("errors.view")), db: Session = Depends(get_db)) -> dict:
    return svc.events(db, limit, kinds={"server_error", "database_error"})


@router.get("/security")
def security(auth: AuthContext = Depends(require_perm("security.view")), db: Session = Depends(get_db)) -> dict:
    return svc.security_summary(db)


@router.get("/audit")
def audit_log(limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0, le=100_000), action: str = Query("", max_length=40),
              actor: str = Query("", max_length=64), target: str = Query("", max_length=64),
              auth: AuthContext = Depends(require_perm("audit.view")), db: Session = Depends(get_db)) -> dict:
    return audit.entries(db, limit, offset, action, actor, target)


@router.get("/audit/verify")
def audit_verify(auth: AuthContext = Depends(require_perm("audit.view")), db: Session = Depends(get_db)) -> dict:
    return audit.verify(db)


@router.get("/admins")
def admins(auth: AuthContext = Depends(require_perm("admins.view")), db: Session = Depends(get_db)) -> dict:
    return {"items": svc.admins(db)}


@router.post("/admins/{username}/remove", status_code=204)
def remove_admin(username: str, body: ReauthIn, request: Request, auth: AuthContext = Depends(require_perm("admins.remove", write=True)),
                 db: Session = Depends(get_db)) -> Response:
    _reauth(request, db, auth, body.password)
    try:
        svc.remove_admin(db, auth.user, username)
    except svc.AdminError as e:
        raise _fail(e) from None
    return Response(status_code=204)


@router.put("/settings/registration", status_code=204)
def registration(body: RegistrationIn, auth: AuthContext = Depends(require_perm("settings.registration", write=True)), db: Session = Depends(get_db)) -> Response:
    svc.set_registration(db, auth.user, body.open)
    return Response(status_code=204)
