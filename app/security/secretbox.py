"""Seals small server-side secrets (today: administrator authenticator secrets) so a copy of the database alone does not reveal them.

AES-256-GCM from the `cryptography` package; the key is derived with HKDF-SHA256 from TORMAIL_SECRET_KEY, which lives in the server's
environment, not in the database. The value is bound to its owner (the user id is authenticated data), so a sealed secret copied onto
another account does not open. This is protection for backups and database dumps. It does NOT protect against someone who has both the
database and the server's environment, and rotating TORMAIL_SECRET_KEY makes existing sealed values unreadable (re-enrol the authenticator).
"""
from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PREFIX = "v1:"


class CannotOpen(Exception):
    pass


def _key(secret_key: str, purpose: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"tormail secretbox " + purpose.encode()).derive(secret_key.encode())


def is_sealed(value: str | None) -> bool:
    return bool(value) and value.startswith(PREFIX)


def seal(secret_key: str, purpose: str, bound_to: str, plaintext: str) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(_key(secret_key, purpose)).encrypt(nonce, plaintext.encode(), bound_to.encode())
    return PREFIX + base64.b64encode(nonce + ct).decode()


def open_sealed(secret_key: str, purpose: str, bound_to: str, value: str) -> str:
    try:
        raw = base64.b64decode(value[len(PREFIX):], validate=True)
        return AESGCM(_key(secret_key, purpose)).decrypt(raw[:12], raw[12:], bound_to.encode()).decode()
    except (InvalidTag, ValueError):
        raise CannotOpen from None
