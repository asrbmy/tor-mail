"""Remote key discovery. A local user asks for `name@server.onion`; this server fetches the key from that (trusted) server over Tor
with a signed request, checks the signed answer, and hands the key to the browser. The browser pins it on first use and verifies
the fingerprint itself; the server never decides that a key is genuine."""
from __future__ import annotations

import json

from sqlalchemy.orm import Session

from app.config import Settings
from app.federation import signing, trust
from app.federation.address import Address
from app.federation.identity import ServerIdentity
from app.federation.transport import TorTransport, TransportError
from app.models import RemoteServer
from app.security import ratelimit
from sqlalchemy import select


class KeyLookupError(Exception):
    """`code`: not_connected | rate_limited | unreachable | unknown_user | bad_answer. Fixed strings, safe to show."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def path_for(username: str) -> str:
    return f"/federation/v1/users/{username}/key"


def lookup(db: Session, settings: Settings, ident: ServerIdentity, transport: TorTransport, local_user_id: str, addr: Address) -> dict:
    peer = db.scalar(select(RemoteServer).where(RemoteServer.onion == addr.server, RemoteServer.status == "trusted"))
    if peer is None:
        raise KeyLookupError("not_connected")
    if not ratelimit.hit(db, f"fed:keylookup:{local_user_id}", settings.federation_keylookups_per_hour, 3600):
        db.commit()
        raise KeyLookupError("rate_limited")
    db.commit()
    path = path_for(addr.username)
    headers = signing.sign_request(ident, settings.federation_onion, addr.server, "GET", path, b"")
    try:
        resp = transport.get(addr.server, path, headers)
    except TransportError:
        raise KeyLookupError("unreachable") from None
    if resp.status == 404:
        raise KeyLookupError("unknown_user")
    pinned = trust.pinned_key_for(db, addr.server)
    if resp.status != 200 or pinned is None or not signing.verify_response(
            resp.headers, addr.server, settings.federation_onion, headers[signing.H_ID], 200, resp.body, pinned):
        raise KeyLookupError("bad_answer")
    try:
        data = json.loads(resp.body)
        key, fpr, name = data["public_key"], data["fingerprint"], data["username"]
        if not all(isinstance(x, str) for x in (key, fpr, name)) or name != addr.username or len(key) > 80_000 or len(fpr) > 100:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise KeyLookupError("bad_answer") from None
    return {"username": f"{name}@{addr.server}", "public_key": key, "fingerprint": fpr, "server": addr.server,
            "server_fingerprint": peer.fingerprint, "remote": True}
