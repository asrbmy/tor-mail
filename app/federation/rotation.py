"""Delivering our own key-rotation statement to peers, and accepting theirs.

The statement is public and self-authenticating: it names the server, the new public key and a signature made by the OLD key. A peer
switches its pin only if the key it has pinned signed it (trust.accept_rotation), so nobody who lacks the old key can use this
endpoint to change anything. It is not signed like other federation requests, because after a rotation the sender's requests are
signed with a key the peer has not accepted yet; that is exactly the gap this closes.

If the old key is lost or stolen there is still no automatic path: the peer's operator revokes and re-adds the server.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.federation import trust
from app.federation.outbox import backoff_seconds
from app.federation.transport import TorTransport, TransportError
from app.models import FederationRotation, RemoteServer, utcnow
from app.services import audit

log = logging.getLogger("tormail")
PATH = "/federation/v1/rotation"
MAX_BODY = 2048
STUCK_AFTER = timedelta(minutes=10)


def enqueue(db: Session, statement: dict[str, str], now: datetime | None = None) -> int:
    """One row per trusted peer. Older unfinished rows for the same peer are replaced: only the newest statement matters."""
    now = now or utcnow()
    body = json.dumps(statement, separators=(",", ":"), sort_keys=True)
    peers = list(db.scalars(select(RemoteServer.onion).where(RemoteServer.status == "trusted")))
    for onion in peers:
        db.execute(update(FederationRotation).where(FederationRotation.server == onion, FederationRotation.state.in_(("queued", "sending")))
                   .values(state="dead", last_error="superseded", updated_at=now))
        db.add(FederationRotation(server=onion, statement=body, state="queued", next_attempt_at=now, created_at=now, updated_at=now))
    audit.write(db, "server-cli", "cli", "fed_rotation_queue", "-", "ok", f"{len(peers)} peers")
    db.commit()
    return len(peers)


def _finish(row: FederationRotation, settings: Settings, now: datetime, code: str, permanent: bool = False) -> None:
    row.attempts += 1
    row.last_error, row.updated_at = code, now
    if permanent:
        row.state = "refused"
    elif row.attempts >= settings.federation_max_attempts:
        row.state = "dead"
    else:
        row.state, row.next_attempt_at = "queued", now + timedelta(seconds=backoff_seconds(settings, row.attempts))


def run_due(factory: sessionmaker, settings: Settings, transport: TorTransport, now: datetime | None = None) -> int:
    """Sends due statements. Returns how many were tried. Called from the federation worker every cycle."""
    now = now or utcnow()
    with factory() as db:
        db.execute(update(FederationRotation).where(FederationRotation.state == "sending", FederationRotation.updated_at < now - STUCK_AFTER)
                   .values(state="queued"))
        db.commit()
        ids = list(db.scalars(select(FederationRotation.id).where(FederationRotation.state == "queued", FederationRotation.next_attempt_at <= now)
                              .order_by(FederationRotation.next_attempt_at).limit(50)))
    tried = 0
    for rid in ids:
        with factory() as db:
            claimed = db.execute(update(FederationRotation).where(FederationRotation.id == rid, FederationRotation.state == "queued")
                                 .values(state="sending", updated_at=now)).rowcount
            db.commit()
            if not claimed:
                continue
            row = db.get(FederationRotation, rid)
            tried += 1
            peer = db.scalar(select(RemoteServer).where(RemoteServer.onion == row.server))
            if peer is None or peer.status != "trusted":
                _finish(row, settings, now, "not_trusted", permanent=True)       # we no longer trust it: nothing to tell it
                db.commit()
                continue
            try:
                resp = transport.post(row.server, PATH, {}, row.statement.encode())
            except TransportError as e:
                _finish(row, settings, now, e.code)
            except Exception:  # noqa: BLE001
                log.error("event=federation_rotation_error")
                _finish(row, settings, now, "error")
            else:
                if resp.status == 200 and _accepted(resp.body):
                    row.state, row.attempts, row.last_error, row.updated_at = "delivered", row.attempts + 1, "", now
                elif resp.status in (400, 404, 413, 422):
                    _finish(row, settings, now, f"refused_{resp.status}", permanent=True)
                else:
                    _finish(row, settings, now, f"http_{resp.status}")
            db.commit()
    return tried


def _accepted(body: bytes) -> bool:
    try:
        return json.loads(body).get("result") == "accepted"
    except (ValueError, AttributeError):
        return False


def receive(db: Session, settings: Settings, body: bytes) -> bool:
    """Handles a peer's statement. True only if our pin for that server now equals the statement's new key. Every failure looks the same
    to the caller (unknown server, not trusted, wrong signature, malformed)."""
    from app.security import ratelimit
    if len(body) > MAX_BODY or not ratelimit.hit(db, "fedrotation", 120, 3600):
        db.commit()
        return False
    try:
        statement = json.loads(body)
        if not isinstance(statement, dict) or not all(isinstance(statement.get(k), str) for k in ("server", "new_key", "signature")):
            raise ValueError
        onion = statement["server"]
        srv = db.scalar(select(RemoteServer).where(RemoteServer.onion == onion))
        if srv is not None and srv.status == "trusted" and srv.public_key == statement["new_key"]:
            db.commit()
            return True                  # a retry after our acknowledgment was lost: already applied
        trust.accept_rotation(db, onion, statement)
        db.commit()
        return True
    except (ValueError, trust.TrustError):
        db.commit()                      # a refused statement is audited
        return False
