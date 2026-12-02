from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Iterator

from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import User, UserSession
from app.services import auth as auth_service


def get_settings_dep(request: Request) -> Settings:
    return request.app.state.settings


def cookie_name(settings: Settings) -> str:
    # The __Host- prefix is only valid on Secure cookies.
    return "__Host-tm_session" if settings.cookie_secure else "tm_session"


def get_db(request: Request) -> Iterator[Session]:
    db: Session = request.app.state.session_factory()
    try:
        yield db
    finally:
        db.close()


@dataclass
class AuthContext:
    user: User
    session: UserSession
    token: str
    csrf: str


def authenticate(request: Request, db: Session) -> AuthContext:
    settings: Settings = request.app.state.settings
    token = request.cookies.get(cookie_name(settings))
    if not token or len(token) > 128:
        raise HTTPException(status_code=401, detail="Not authenticated")
    session = auth_service.resolve_session(db, settings, token)
    user = db.get(User, session.user_id) if session else None
    if session is None or user is None or user.suspended_at is not None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return AuthContext(user, session, token, auth_service.csrf_token(request.app.state.secret, session))


def current_auth(request: Request, db: Session = Depends(get_db)) -> AuthContext:
    return authenticate(request, db)


def require_csrf(request: Request, auth: AuthContext = Depends(current_auth)) -> AuthContext:
    sent = request.headers.get("x-csrf-token", "")
    if not hmac.compare_digest(sent.encode(), auth.csrf.encode()):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")
    return auth


def require_admin(request: Request, auth: AuthContext = Depends(current_auth)) -> AuthContext:
    """Any administrator. The role is a database flag that only the server's command line can set. It grants the admin API
    and nothing else: chat and mail endpoints still check membership and ownership exactly as for anyone else."""
    if not auth.user.is_admin:
        raise HTTPException(status_code=404, detail="Not found")        # 404 so the existence of the admin area is not advertised
    if request.app.state.settings.require_admin_mfa and not auth.user.totp_secret:
        raise HTTPException(status_code=403, detail="Administrator access requires an authenticator. Ask the server operator to enrol one.")
    return auth


def _csrf_ok(request: Request, auth: AuthContext) -> None:
    sent = request.headers.get("x-csrf-token", "")
    if not hmac.compare_digest(sent.encode(), auth.csrf.encode()):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def require_admin_csrf(request: Request, auth: AuthContext = Depends(require_admin)) -> AuthContext:
    _csrf_ok(request, auth)
    return auth


def require_perm(permission: str, write: bool = False):
    """Dependency factory: the caller must be an administrator whose role grants `permission`. Non-administrators get 404;
    an administrator without the permission gets 403 and the attempt is written to the audit log. Checked on every request,
    on the server, from the database: the front end hiding a button is only a convenience."""
    from app.services import admin as admin_svc, audit

    def dep(request: Request, auth: AuthContext = Depends(require_admin), db=Depends(get_db)) -> AuthContext:
        if write:
            _csrf_ok(request, auth)
        if not admin_svc.can(auth.user, permission):
            audit.write(db, auth.user.username, admin_svc.role_of(auth.user) or "none", "denied", permission, "denied", request.method)
            db.commit()
            raise HTTPException(status_code=403, detail="Your administrator role does not allow this.")
        return auth
    return dep
