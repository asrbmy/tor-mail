from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy.orm import Session

from app.deps import AuthContext, current_auth, get_db, require_csrf
from app.routes.auth import Strict
from app.services import keys as svc

router = APIRouter(prefix="/api", tags=["keys"])


class KeyIn(Strict):
    public_key: str = Field(max_length=80_000)
    fingerprint: str = Field(max_length=100)
    # Only for users who opt in to server-side backup. Must already be passphrase-encrypted by the browser.
    encrypted_private_key: str | None = Field(default=None, max_length=150_000)


def _view(key: svc.UserKey) -> dict:
    return {
        "public_key": key.public_key_armored, "fingerprint": key.fingerprint,
        "created_at": key.created_at.isoformat() + "Z", "has_server_backup": key.encrypted_private_key is not None,
    }


@router.get("/keys/me")
def my_key(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    key = svc.active_key(db, auth.user.id)
    if key is None:
        raise HTTPException(404, "No encryption key set up")
    return _view(key)


@router.put("/keys/me")
def set_my_key(body: KeyIn, request: Request, auth: AuthContext = Depends(require_csrf),
               db: Session = Depends(get_db)) -> dict:
    try:
        key = svc.set_active_key(db, request.app.state.settings, auth.user, body.public_key, body.fingerprint,
                                 body.encrypted_private_key)
    except svc.InvalidKey as e:
        raise HTTPException(422, str(e)) from None
    except svc.KeyLimited:
        raise HTTPException(429, "Too many key changes today", headers={"Retry-After": "3600"}) from None
    return _view(key)


class RevokeIn(Strict):
    revocation_certificate: str = Field(max_length=80_000)


@router.post("/keys/me/revoke")
def revoke_my_key(body: RevokeIn, auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> dict:
    try:
        key = svc.revoke_active(db, auth.user, body.revocation_certificate)
    except svc.InvalidKey as e:
        raise HTTPException(422, str(e)) from None
    except svc.NoKey:
        raise HTTPException(404, "You have no active key to revoke") from None
    return {"revoked": True, "fingerprint": key.fingerprint}


@router.get("/keys/me/history")
def my_key_history(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    return {"keys": svc.history(db, auth.user.id)}


@router.get("/keys/me/backup")
def get_backup(auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    try:
        return {"encrypted_private_key": svc.get_backup(db, auth.user.id)}
    except svc.NoKey:
        raise HTTPException(404, "No server-side backup") from None


@router.delete("/keys/me/backup", status_code=204)
def delete_backup(auth: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    try:
        svc.delete_backup(db, auth.user.id)
    except svc.NoKey:
        raise HTTPException(404, "No server-side backup") from None
    return Response(status_code=204)


@router.get("/users/{username}/key")
def user_key(username: str, request: Request, auth: AuthContext = Depends(current_auth), db: Session = Depends(get_db)) -> dict:
    """Public key of another user. Authenticated only, so anonymous visitors cannot enumerate accounts."""
    if "@" in username:
        return _remote_key(username, request, auth, db)
    if len(username) > 64:
        raise HTTPException(404, "No key for that user")
    try:
        name, key = svc.public_for_username(db, username)
    except svc.NoKey:
        gone = svc.revoked_for_username(db, username)
        if gone is not None:           # 410: the key existed and its owner revoked it; the proof is included for clients to verify
            return JSONResponse(status_code=410, content={
                "detail": "This person revoked their key. They must create a new one before they can receive messages.",
                "revoked": True, "fingerprint": gone.fingerprint, "revocation_certificate": gone.revocation_certificate})
        raise HTTPException(404, "No key for that user") from None
    return {"username": name, "public_key": key.public_key_armored, "fingerprint": key.fingerprint}


def _remote_key(text: str, request: Request, auth: AuthContext, db: Session) -> dict:
    """`name@server.onion`: fetched from that server over Tor. The answer says plainly that the user is remote."""
    from app.federation import address, keys as fed_keys
    st = request.app.state
    if not st.settings.federation_enabled or st.federation_transport is None:
        raise HTTPException(404, "No key for that user")
    try:
        addr = address.resolve(text, st.settings.federation_onion)
    except address.AddressError:
        raise HTTPException(404, "No key for that user") from None
    if addr.is_local:
        return user_key(addr.username, request, auth, db)
    try:
        return fed_keys.lookup(db, st.settings, st.federation_identity, st.federation_transport, str(auth.user.id), addr)
    except fed_keys.KeyLookupError as e:
        status, msg = {"not_connected": (409, "This server is not connected to that remote server"),
                       "rate_limited": (429, "Too many remote key lookups. Try again later."),
                       "unreachable": (502, "The remote server could not be reached"),
                       "unknown_user": (404, "No key for that user"),
                       "bad_answer": (502, "The remote server gave an invalid answer")}[e.code]
        raise HTTPException(status, msg, headers={"Retry-After": "3600"} if status == 429 else None) from None
