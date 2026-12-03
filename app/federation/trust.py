"""Which remote servers we trust, and how their identity keys are pinned.

Workflow: an operator adds a server with its onion address and public key (obtained out of band) -> status `pending`, shown with
its fingerprint -> a second step approves it and must repeat the fingerprint the operator verified with the other operator.
A key is never replaced silently: `accept_rotation` only takes a new key that the *currently pinned* key signed; otherwise the
server must be revoked and re-added, which needs a fresh out-of-band check."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.federation import identity
from app.federation.address import normalize_onion
from app.models import FederationNonce, RemoteServer
from app.models.base import utcnow
from app.services import audit


class TrustError(Exception):
    pass


def _get(db: Session, onion: str) -> RemoteServer:
    srv = db.scalar(select(RemoteServer).where(RemoteServer.onion == normalize_onion(onion)))
    if srv is None:
        raise TrustError("unknown server")
    return srv


def _norm_fp(text: str) -> str:
    return "".join(text.lower().split())


def add_server(db: Session, actor: str, role: str, onion: str, public_key_b64: str, own_onion: str = "", note: str = "") -> RemoteServer:
    onion = normalize_onion(onion)
    if own_onion and onion == own_onion:
        raise TrustError("that is this server's own address")
    raw = identity.public_from_b64(public_key_b64)
    existing = db.scalar(select(RemoteServer).where(RemoteServer.onion == onion))
    if existing is not None and existing.status in ("revoked", "blocked"):
        # Deliberate re-add after revocation or a block: back to `pending` with the freshly supplied key, which must be approved again.
        existing.public_key, existing.fingerprint = identity.public_b64(raw), identity.fingerprint(raw)
        existing.status, existing.note, existing.updated_at = "pending", note[:120], utcnow()
        audit.write(db, actor, role, "fed_server_add", onion, "ok", "re-added " + existing.fingerprint[:12])
        return existing
    srv = RemoteServer(onion=onion, status="pending", public_key=identity.public_b64(raw), fingerprint=identity.fingerprint(raw),
                       note=note[:120])
    db.add(srv)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise TrustError("server already added") from None
    audit.write(db, actor, role, "fed_server_add", onion, "ok", srv.fingerprint[:20])
    return srv


def approve(db: Session, actor: str, role: str, onion: str, fingerprint_confirm: str) -> RemoteServer:
    srv = _get(db, onion)
    if srv.status == "blocked":
        raise TrustError("server is blocked; add it again with a freshly verified key to start over")
    if srv.status == "revoked":
        raise TrustError("trust was revoked; add the server again with a freshly verified key")
    if _norm_fp(fingerprint_confirm) != _norm_fp(srv.fingerprint):
        audit.write(db, actor, role, "fed_server_approve", srv.onion, "failed", "fingerprint mismatch")
        raise TrustError("fingerprint does not match")
    srv.status, srv.updated_at = "trusted", utcnow()
    audit.write(db, actor, role, "fed_server_approve", srv.onion, "ok")
    return srv


def block(db: Session, actor: str, role: str, onion: str) -> RemoteServer:
    srv = _get(db, onion)
    srv.status, srv.updated_at = "blocked", utcnow()
    audit.write(db, actor, role, "fed_server_block", srv.onion, "ok")
    return srv


def revoke(db: Session, actor: str, role: str, onion: str) -> RemoteServer:
    srv = _get(db, onion)
    srv.status, srv.updated_at = "revoked", utcnow()
    audit.write(db, actor, role, "fed_server_revoke", srv.onion, "ok")
    return srv


def pinned_key_for(db: Session, onion: str) -> bytes | None:
    """The public key of a *trusted* server, else None. Pending, blocked and revoked servers all look the same to a caller."""
    srv = db.scalar(select(RemoteServer).where(RemoteServer.onion == onion, RemoteServer.status == "trusted"))
    return identity.public_from_b64(srv.public_key) if srv else None


def rotation_message(onion: str, new_public_b64: str) -> bytes:
    return f"TM-FED-1 key-rotation\n{onion}\n{new_public_b64}".encode()


def make_rotation_statement(old: identity.ServerIdentity, onion: str, new_public_raw: bytes) -> dict[str, str]:
    new_b64 = identity.public_b64(new_public_raw)
    sig = old.sign(rotation_message(onion, new_b64))
    return {"server": onion, "new_key": new_b64, "signature": base64.urlsafe_b64encode(sig).decode().rstrip("=")}


def accept_rotation(db: Session, onion: str, statement: dict[str, str]) -> RemoteServer:
    """Switch the pin to a new key only if the currently pinned key signed it. The server stays `trusted`."""
    srv = _get(db, onion)
    if srv.status != "trusted" or statement.get("server") != srv.onion:
        raise TrustError("rotation refused")
    try:
        new_raw = identity.public_from_b64(statement["new_key"])
        sig = base64.urlsafe_b64decode(statement["signature"] + "=" * (-len(statement["signature"]) % 4))
    except (KeyError, ValueError, TypeError):
        raise TrustError("rotation refused") from None
    if not identity.verify(identity.public_from_b64(srv.public_key), sig, rotation_message(srv.onion, statement["new_key"])):
        audit.write(db, "federation", "system", "fed_key_change", srv.onion, "denied", "bad rotation signature")
        raise TrustError("rotation refused")
    srv.public_key, srv.fingerprint, srv.updated_at = identity.public_b64(new_raw), identity.fingerprint(new_raw), utcnow()
    audit.write(db, "federation", "system", "fed_key_rotate", srv.onion, "ok", srv.fingerprint[:20])
    return srv


def remember_request(db: Session, sender: str, request_id: str, now: datetime | None = None) -> bool:
    """Record a request id; False if it was seen before (replay). The primary key makes this race-safe."""
    try:
        with db.begin_nested():
            db.add(FederationNonce(sender=sender, request_id=request_id, seen_at=(now or utcnow()).replace(tzinfo=None)))
            db.flush()
    except IntegrityError:
        return False
    return True


def purge_nonces(db: Session, older_than_seconds: int = 900, now: datetime | None = None) -> int:
    cutoff = (now or utcnow()).replace(tzinfo=None) - timedelta(seconds=older_than_seconds)
    return db.execute(delete(FederationNonce).where(FederationNonce.seen_at < cutoff)).rowcount or 0
