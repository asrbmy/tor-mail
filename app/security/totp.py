"""TOTP (RFC 6238, HMAC-SHA1, 30 s steps, 6 digits) for administrator sign-in. Standard algorithm from the standard library, nothing new."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
from urllib.parse import quote

STEP = 30
DIGITS = 6


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _code(secret: str, step: int, digits: int = DIGITS) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8), casefold=True)
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


def verify(secret: str, code: str, now: float, last_step: int | None, window: int = 1) -> int | None:
    """Returns the matching time step, or None. A step at or before `last_step` is refused so a code cannot be used twice."""
    code = (code or "").strip().replace(" ", "")
    if len(code) != DIGITS or not code.isdigit():
        return None
    current = int(now // STEP)
    for step in range(current - window, current + window + 1):
        if hmac.compare_digest(_code(secret, step), code) and (last_step is None or step > last_step):
            return step
    return None


def provisioning_uri(secret: str, account: str, issuer: str = "Tor-Mail") -> str:
    return f"otpauth://totp/{quote(issuer)}:{quote(account)}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits={DIGITS}&period={STEP}"
