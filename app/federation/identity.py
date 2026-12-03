"""The server's own federation identity: an Ed25519 signing key, separate from Tor's onion key and from every user's OpenPGP
keys. The private key lives in a 0600 file outside the database; the database never holds it. A server's identity is pinned
by its fingerprint (SHA-256 of the raw public key, shown as grouped hex) that operators compare out of band."""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def fingerprint(public_raw: bytes) -> str:
    h = hashlib.sha256(public_raw).hexdigest()
    return " ".join(h[i:i + 8] for i in range(0, 64, 8))


def public_b64(public_raw: bytes) -> str:
    return base64.urlsafe_b64encode(public_raw).decode().rstrip("=")


def public_from_b64(text: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as e:  # noqa: BLE001
        raise ValueError("invalid public key") from e
    if len(raw) != 32:
        raise ValueError("invalid public key")
    return raw


def verify(public_raw: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public_raw).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


class ServerIdentity:
    def __init__(self, key: Ed25519PrivateKey):
        self._key = key
        self.public_raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.public_raw)

    def sign(self, message: bytes) -> bytes:
        return self._key.sign(message)

    @classmethod
    def generate(cls) -> "ServerIdentity":
        return cls(Ed25519PrivateKey.generate())

    def save(self, path: str | Path) -> None:
        """Write the private key, refusing to overwrite (use `rotate` to replace). Mode 0600."""
        pem = self._key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)

    @classmethod
    def load(cls, path: str | Path) -> "ServerIdentity":
        p = Path(path)
        if p.stat().st_mode & 0o077:
            raise PermissionError(f"{p} must not be readable by group or others (chmod 600)")
        key = serialization.load_pem_private_key(p.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("federation key must be Ed25519")
        return cls(key)
