"""Signed federation requests. Every request carries five headers and is signed with the sender's Ed25519 identity key over a
canonical string that binds the protocol version, method, path (with query), sender, *intended recipient*, timestamp, request
id and the SHA-256 of the body. Binding the recipient stops a request captured at one server being replayed at another."""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone

from app.federation import identity
from app.federation.address import AddressError, normalize_onion

PROTOCOL = "TM-FED-1"
H_SERVER, H_TIME, H_ID, H_SIG = "X-TM-Server", "X-TM-Time", "X-TM-Request-Id", "X-TM-Signature"
MAX_SKEW_SECONDS = 300
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{22,64}$")


class SignatureError(Exception):
    """Reason codes are short fixed strings, safe to log and to return to the caller."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def canonical(method: str, path: str, sender: str, recipient: str, timestamp: int, request_id: str, body: bytes) -> bytes:
    for part in (method, path, sender, recipient, request_id):
        if "\n" in part or "\r" in part:
            raise SignatureError("malformed")
    return "\n".join([PROTOCOL, method.upper(), path, sender, recipient, str(timestamp), request_id,
                      hashlib.sha256(body).hexdigest()]).encode()


def new_request_id() -> str:
    return secrets.token_urlsafe(16)


def sign_request(ident: identity.ServerIdentity, own_onion: str, to_onion: str, method: str, path: str, body: bytes,
                 now: datetime | None = None) -> dict[str, str]:
    ts = int((now or datetime.now(timezone.utc)).timestamp())
    rid = new_request_id()
    sig = ident.sign(canonical(method, path, own_onion, to_onion, ts, rid, body))
    return {H_SERVER: own_onion, H_TIME: str(ts), H_ID: rid, H_SIG: base64.urlsafe_b64encode(sig).decode().rstrip("=")}


@dataclass(frozen=True)
class Verified:
    sender: str
    request_id: str
    timestamp: int


def verify_request(headers: dict[str, str], method: str, path: str, body: bytes, own_onion: str, sender_public_raw_for,
                   now: datetime | None = None) -> Verified:
    """Check structure, clock skew and signature. `sender_public_raw_for(onion)` returns the pinned public key bytes of a
    *trusted* sender or None; an unknown or untrusted sender fails with the same code as a bad signature, so the response does not
    reveal which servers are trusted. Replay (request-id reuse) is enforced separately against the database by the caller."""
    h = {k.lower(): v for k, v in headers.items()}
    try:
        sender = normalize_onion(h.get(H_SERVER.lower(), ""))
        ts = int(h.get(H_TIME.lower(), ""))
        rid = h.get(H_ID.lower(), "")
        sig_text = h.get(H_SIG.lower(), "")
    except (AddressError, ValueError):
        raise SignatureError("malformed") from None
    if not _ID_RE.match(rid) or not sig_text or len(sig_text) > 200:
        raise SignatureError("malformed")
    current = int((now or datetime.now(timezone.utc)).timestamp())
    if abs(current - ts) > MAX_SKEW_SECONDS:
        raise SignatureError("stale")
    pub = sender_public_raw_for(sender)
    try:
        sig = base64.urlsafe_b64decode(sig_text + "=" * (-len(sig_text) % 4))
        message = canonical(method, path, sender, own_onion, ts, rid, body)
    except (ValueError, SignatureError):
        raise SignatureError("malformed") from None
    if pub is None or not identity.verify(pub, sig, message):
        raise SignatureError("unauthorized")
    return Verified(sender, rid, ts)


# ---- signed responses: the sender checks that the acknowledgment really comes from the server it asked ----------------------------

def _response_canonical(responder: str, requester: str, request_id: str, status: int, body: bytes) -> bytes:
    return "\n".join([PROTOCOL + " response", responder, requester, request_id, str(status), hashlib.sha256(body).hexdigest()]).encode()


def sign_response(ident: identity.ServerIdentity, own_onion: str, requester: str, request_id: str, status: int,
                  body: bytes) -> dict[str, str]:
    sig = ident.sign(_response_canonical(own_onion, requester, request_id, status, body))
    return {H_SERVER: own_onion, H_SIG: base64.urlsafe_b64encode(sig).decode().rstrip("=")}


def verify_response(headers: dict[str, str], expected_responder: str, own_onion: str, request_id: str, status: int, body: bytes,
                    responder_public_raw: bytes) -> bool:
    h = {k.lower(): v for k, v in headers.items()}
    if h.get(H_SERVER.lower()) != expected_responder:
        return False
    sig_text = h.get(H_SIG.lower(), "")
    try:
        sig = base64.urlsafe_b64decode(sig_text + "=" * (-len(sig_text) % 4))
    except ValueError:
        return False
    return identity.verify(responder_public_raw, sig, _response_canonical(expected_responder, own_onion, request_id, status, body))
