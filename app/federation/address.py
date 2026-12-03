"""Federated addresses: `username@<56 chars>.onion`. The server part must be a real v3 onion address, including its checksum
(rend-spec-v3: base32(pubkey[32] | checksum[2] | version=3), checksum = SHA3-256(".onion checksum" | pubkey | version)[:2])."""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from dataclasses import dataclass

from app.security import policy

_B32 = re.compile(r"^[a-z2-7]{56}$")


class AddressError(ValueError):
    pass


def normalize_onion(host: str) -> str:
    """Return the canonical (lower-case, no scheme/port/path) 56-char onion label plus '.onion'; raise AddressError otherwise."""
    if not isinstance(host, str) or len(host) > 100:
        raise AddressError("invalid server address")
    h = host.lower()
    if not h.endswith(".onion"):
        raise AddressError("server address must end in .onion")
    label = h[: -len(".onion")]
    if not _B32.fullmatch(label):          # rejects subdomains, ports, paths, userinfo, IPs, whitespace, unicode
        raise AddressError("server address must be a v3 onion address")
    try:
        raw = base64.b32decode(label.upper())
    except (binascii.Error, ValueError):
        raise AddressError("server address must be a v3 onion address") from None
    pub, checksum, version = raw[:32], raw[32:34], raw[34:35]
    if version != b"\x03":
        raise AddressError("server address must be a v3 onion address")
    if hashlib.sha3_256(b".onion checksum" + pub + version).digest()[:2] != checksum:
        raise AddressError("onion address checksum does not match")
    return h


@dataclass(frozen=True)
class Address:
    username: str
    server: str | None      # None = a local user (no server part given)

    @property
    def is_local(self) -> bool:
        return self.server is None

    def __str__(self) -> str:
        return self.username if self.server is None else f"{self.username}@{self.server}"


def _username(raw: str) -> str:
    u = policy.normalize_username(raw)
    if not policy.USERNAME_RE.match(u):
        raise AddressError("invalid address")
    return u


def parse(text: str) -> Address:
    """`name` -> local; `name@xxxx.onion` -> remote. Usernames follow the same rules as registration. Exactly one '@'."""
    if not isinstance(text, str) or len(text) > 200 or text.count("@") > 1 or any(c.isspace() for c in text):
        raise AddressError("invalid address")
    if "@" not in text:
        return Address(_username(text), None)
    name, host = text.split("@")
    return Address(_username(name), normalize_onion(host))


def resolve(text: str, own_onion: str | None) -> Address:
    """Like `parse`, but an address whose server part is this server is local (so `bob@<our onion>` is just `bob`)."""
    a = parse(text)
    if a.server is not None and own_onion and a.server == own_onion:
        return Address(a.username, None)
    return a
