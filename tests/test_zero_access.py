"""Zero-access guards at the server boundary. (Proof that real browsers encrypt before sending is in tests/e2e.)"""
import logging

import pytest

from app.models.base import Base
import app.models  # noqa: F401
from tests.conftest import PW, new_client
from tests.test_chat import BLOB, CT, direct, group, say, trio  # noqa: F401  (fixture)

# Every column that can hold text or bytes, and what it is allowed to hold. A new column fails this test until it is
# classified here, which forces the question "could this ever hold something readable?" at review time.
CLASSIFIED = {
    "remote_servers.onion": "peer server onion address", "remote_servers.status": "trust state", "remote_servers.public_key": "peer server public key (not a user key)",
    "remote_servers.fingerprint": "peer key fingerprint", "remote_servers.note": "operator note about a peer server",
    "messages.remote_sender": "sender address `name@server.onion` for federated mail (metadata, not content)",
    "federation_jobs.server": "peer server onion address", "federation_jobs.recipients": "usernames on the peer server (JSON)",
    "federation_jobs.status": "queue state", "federation_jobs.last_error": "fixed error code", "federation_jobs.results": "per-recipient acknowledgment codes (JSON)",
    "federation_receipts.sender": "peer server onion address", "federation_receipts.message_id": "remote message id",
    "federation_receipts.results": "acknowledgment codes (JSON)",
    "chat_messages.remote_sender": "sender address `name@server.onion` for federated chat (metadata, not content)",
    "chat_remotes.address": "remote party of a federated direct chat", "chat_remotes.server": "peer server onion address",
    "federation_blobs_in.sender": "peer server onion address", "federation_blobs_in.blob_id": "attachment id",
    "federation_blobs_in.data": "opaque OpenPGP ciphertext of an attachment",
    "federation_nonces.sender": "peer server onion address", "federation_nonces.request_id": "random request id, replay guard",
    "app_settings.key": "operator switch name", "app_settings.value": "operator switch value",
    "chat_blobs.data": "OpenPGP ciphertext (encrypted in the browser)",
    "chat_members.role": "role word",
    "chat_messages.ciphertext": "OpenPGP ciphertext", "chat_messages.client_id": "random retry id",
    "chats.kind": "direct|group", "chats.direct_key": "ordered pair of user ids", "chats.meta_ciphertext": "OpenPGP ciphertext (group title)",
    "folders.kind": "folder word",
    "drafts.ciphertext": "OpenPGP ciphertext encrypted to the author (recipients, subject and body together)",
    "user_docs.ciphertext": "OpenPGP ciphertext encrypted to the owner (contacts, folders)",
    "scheduled_mail.ciphertext": "OpenPGP ciphertext, erased after sending", "scheduled_mail.recipients": "recipient addresses (the server sees these for any send)",
    "scheduled_mail.state": "state word", "scheduled_mail.error": "fixed server-written reason text, never message content",
    "scheduled_chat.ciphertext": "OpenPGP ciphertext for the chat members, erased after sending", "scheduled_chat.state": "state word",
    "scheduled_chat.error": "fixed server-written reason text, never message content", "scheduled_chat.client_id": "random retry id",
    "chat_invites.meta_ciphertext": "OpenPGP ciphertext (group title, description, avatar) for the members plus the invitee",
    "chats.send_policy": "setting word (all|admins)",
    "federation_rotations.server": "peer onion address", "federation_rotations.state": "state word",
    "federation_rotations.last_error": "fixed error code", "federation_rotations.statement": "our public key-rotation statement (new public key signed by the old key)",
    "user_keys.revocation_certificate": "public key block carrying a revocation signature (public information)",
    "user_docs.kind": "fixed document type name (contacts, chatfolders); never user content",
    "mail_labels.ciphertext": "OpenPGP ciphertext encrypted to the owner (label names and which messages carry them)",
    "messages.ciphertext": "OpenPGP ciphertext (subject and body together)",
    "rate_limits.key": "keyed hash, not a username",
    "users.totp_secret": "administrator authenticator secret, sealed with the server key (AES-GCM); see docs/ADMIN.md",
    "users.admin_role": "fixed vocabulary (owner, security, support, operator)",
    "audit_log.actor": "operator username or 'server-cli'", "audit_log.actor_role": "fixed vocabulary", "audit_log.action": "fixed vocabulary",
    "audit_log.target": "username or setting name, never content", "audit_log.result": "ok | denied | failed", "audit_log.meta": "short non-sensitive note",
    "audit_log.prev_hash": "hash chain", "audit_log.row_hash": "hash chain", "audit_head.row_hash": "hash chain head",
    "security_events.kind": "fixed vocabulary", "security_events.detail": "exception class name, at most",
    "sessions.token_hash": "SHA-256 of the session token",
    "user_keys.public_key_armored": "public key", "user_keys.fingerprint": "public fingerprint",
    "user_keys.encrypted_private_key": "passphrase-encrypted key; refused unless the operator enables key backup",
    "users.username": "account name", "users.password_hash": "Argon2id hash",
}


def test_every_text_or_binary_column_is_classified():
    actual = {f"{t.name}.{c.name}" for t in Base.metadata.tables.values() for c in t.columns
              if type(c.type).__name__ in ("String", "Text", "LargeBinary", "JSON", "Unicode")}
    assert actual == set(CLASSIFIED), f"unclassified: {sorted(actual - set(CLASSIFIED))}; stale: {sorted(set(CLASSIFIED) - actual)}"
    assert not any("subject" in k or "body" in k or "plaintext" in k for k in CLASSIFIED)      # no readable-content columns exist


def test_server_rejects_content_that_is_not_openpgp_ciphertext(app, trio):
    a, b, _ = trio
    chat = direct(a, b)
    ok = a.post(f"/{chat['id']}/messages", json={"ciphertext": "hello this is plaintext", "members_version": chat["members_version"], "blob_ids": []})
    assert ok.status_code == 422
    assert a.post(f"/{chat['id']}/blobs", content=b"plain text file contents").status_code in (400, 415, 422)
    assert a.post("/", json={"kind": "group", "members": ["bobby"], "meta_ciphertext": "My secret group title"}).status_code in (404, 405, 422)
    r = a.c.post("/api/messages", headers=a.h, json={"to": ["bobby"], "ciphertext": "Subject: plain\n\nplain body"})
    assert r.status_code == 422


def test_logs_never_contain_message_content_usernames_or_passwords(app, trio, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    marker = "UNIQUE-MARKER-4f81"
    a, b, c = trio
    chat = direct(a, b)
    say(a, chat, marker)
    g = group(a, ["bobby", "carol"], marker)
    say(a, g, marker)
    a.post(f"/{chat['id']}/blobs", content=BLOB)
    a.c.post("/api/messages", headers=a.h, json={"to": ["bobby"], "ciphertext": CT.format(marker)})
    new_client(app).post("/api/auth/login", json={"username": "alice", "password": "wrong-" + PW})       # failed login
    new_client(app).post("/api/auth/login", json={"username": "ghost-user", "password": PW})
    import app.services.chat as chat_svc
    monkeypatch.setattr(chat_svc, "list_chats", lambda *x, **k: (_ for _ in ()).throw(RuntimeError(marker + " alice")))
    from fastapi.testclient import TestClient
    q = TestClient(app, raise_server_exceptions=False)
    q.cookies.set("tm_session", b.c.cookies.get("tm_session"))
    assert q.get("/api/chats").status_code == 500                                                           # error path
    text = caplog.text
    for forbidden in (marker, PW, "wrong-", "ghost-user", "bobby", "carol", "BEGIN PGP", "alice"):
        assert forbidden not in text, f"log contains {forbidden!r}"
    assert "event=" in text                                                                                  # logs exist, they just carry no content
