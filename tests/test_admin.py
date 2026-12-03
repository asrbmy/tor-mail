"""Operator features, and proof that the operator role cannot reach message content."""
import json

import pytest

from app.models import SecurityEvent
from app.services import admin as admin_svc
from tests.conftest import PW, csrf, new_client, register
from tests.test_chat import CT, P, direct, group, say, trio  # noqa: F401  (fixture)

FORBIDDEN_KEYS = {"ciphertext", "subject", "body", "public_key", "public_key_armored", "encrypted_private_key", "meta_ciphertext", "password_hash", "totp_secret", "totp_last_step",
                  "token", "token_hash", "preview", "members", "recipients", "sender", "last_message", "blobs", "fingerprint"}
SECRET_MARKERS = ("BEGIN PGP", "SECRET-PLAINTEXT-MARKER", "meta-")


def make_admin(app, name, role="owner"):
    with app.state.session_factory() as db:
        admin_svc.set_admin(db, name, role)


@pytest.fixture
def ops(app, trio):                                                   # noqa: F811
    a, b, c = trio
    make_admin(app, "carol")
    return a, b, c


def walk(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield path + "/" + k, k
            yield from walk(v, path + "/" + k)
    elif isinstance(obj, list):
        for i in obj:
            yield from walk(i, path + "[]")


def test_only_the_server_command_line_creates_admins(app, trio, monkeypatch):
    a, _, _ = trio
    assert a.c.get("/api/admin/overview").status_code == 404                  # hidden from ordinary accounts
    assert a.c.put("/api/admin/settings/registration", headers=a.h, json={"open": False}).status_code == 404
    import scripts.admin as cli
    monkeypatch.setattr(cli, "sessionmaker", lambda _engine: (lambda: app.state.session_factory()))
    main = cli.main
    assert main(["promote", "nobody-here"]) == 1
    assert main(["promote", "alice", "emperor"]) == 2
    assert main([]) == 2
    make_admin(app, "alice")
    r = a.c.get("/api/admin/overview")
    assert r.status_code == 200 and a.c.get("/api/auth/me").json()["is_admin"] is True


def test_overview_reports_health_without_any_content(app, ops):
    a, b, c = ops
    chat = direct(a, b)
    say(a, chat, "SECRET-PLAINTEXT-MARKER")
    r = c.c.get("/api/admin/overview")
    assert r.status_code == 200
    data = r.json()
    assert data["health"]["database"] == "ok" and data["counts"]["accounts"] == 3 and data["counts"]["chat_messages"] == 1
    assert data["counts"]["stored_bytes"] > 0 and "uptime_seconds" in data["health"] and "disk_free_gb" in data["resources"]
    text = json.dumps(data)
    assert not any(m in text for m in SECRET_MARKERS) and "alice" not in text and "bobby" not in text


def test_no_admin_response_contains_content_keys_or_ciphertext(app, ops):
    a, b, c = ops
    chat = direct(a, b)
    say(a, chat, "SECRET-PLAINTEXT-MARKER")
    group(a, ["bobby"], "title")
    for method, path in [("get", "/api/admin/overview"), ("get", "/api/admin/users"), ("get", "/api/admin/events"),
                         ("get", "/api/admin/health"), ("get", "/api/admin/delivery"), ("get", "/api/admin/security"), ("get", "/api/admin/audit"),
                         ("get", "/api/admin/audit/verify"), ("get", "/api/admin/admins"), ("get", "/api/admin/backups"), ("get", "/api/admin/releases"),
                         ("get", "/api/admin/errors"), ("get", "/api/admin/users/bobby"), ("get", "/api/admin/me"),
                         ("get", "/api/admin/federation"), ("get", "/api/admin/federation/jobs")]:
        r = c.c.request(method.upper(), path)
        assert r.status_code == 200, path
        keys = {k for _, k in walk(r.json())}
        assert not (keys & FORBIDDEN_KEYS), f"{path} exposes {keys & FORBIDDEN_KEYS}"
        assert not any(m in r.text for m in SECRET_MARKERS)
    # every admin route in the API schema was exercised above or is a write that returns no body
    ops_found = {(m, p) for p, item in app.openapi()["paths"].items() if p.startswith("/api/admin") for m in item}
    assert {m for m, _ in ops_found} <= {"get", "post", "put"}
    assert len(ops_found) == 28          # a new admin route must be added to the list above (and so to this scan)


def test_admin_role_does_not_open_other_peoples_chats_mail_or_blobs(app, ops):
    a, b, c = ops
    chat = direct(a, b)
    sent = say(a, chat, "SECRET-PLAINTEXT-MARKER").json()
    blob = a.post(f"/{chat['id']}/blobs", content=b"\x85opaque").json()["id"]
    cid = chat["id"]
    assert c.c.get(f"/api/chats/{cid}").status_code == 404
    assert c.c.get(f"/api/chats/{cid}/messages").status_code == 404
    assert c.c.get(f"/api/chats/{cid}/blobs/{blob}").status_code == 404
    assert c.c.post(f"/api/chats/{cid}/messages", headers=c.h, json={"ciphertext": CT.format("x"), "members_version": 0, "blob_ids": []}).status_code == 404
    assert c.c.delete(f"/api/chats/{cid}/messages/{sent['seq']}", headers=c.h).status_code == 404
    assert c.c.post(f"/api/chats/{cid}/members", headers=c.h, json={"usernames": ["carol"], "members_version": chat["members_version"],
                                                                    "meta_ciphertext": CT.format("m")}).status_code == 404     # cannot silently join
    assert c.c.get("/api/chats").json()["items"] == []
    mail = a.c.post("/api/messages", headers=a.h, json={"to": ["bobby"], "ciphertext": CT.format("mail")})
    if mail.status_code in (200, 201):
        mid = mail.json().get("id")
        assert c.c.get(f"/api/mailbox/inbox/{mid}").status_code == 404
    assert c.c.get("/api/keys/bobby").status_code in (200, 404)     # public keys are public to every account anyway, including this one
    assert c.c.get("/api/mailbox/inbox").json()["items"] == []


def test_suspension_blocks_signin_ends_sessions_and_is_reversible(app, ops):
    a, b, c = ops
    assert c.c.post("/api/admin/users/bobby/suspend", headers=c.h).status_code == 204
    assert b.c.get("/api/auth/me").status_code == 401                         # the open session ended at once
    fresh = new_client(app)
    r = fresh.post("/api/auth/login", json={"username": "bobby", "password": PW})
    assert r.status_code == 403 and "suspended" in r.text
    assert fresh.post("/api/auth/login", json={"username": "bobby", "password": "wrong password 12345"}).status_code == 401   # no hint without the password
    assert c.c.post("/api/admin/users/bobby/unsuspend", headers=c.h).status_code == 204
    assert fresh.post("/api/auth/login", json={"username": "bobby", "password": PW}).status_code == 200
    acts = [e["action"] for e in c.c.get("/api/admin/audit").json()["items"]]
    assert "account_suspend" in acts and "account_unsuspend" in acts


def test_suspension_guards(app, ops):
    a, b, c = ops
    assert c.c.post("/api/admin/users/carol/suspend", headers=c.h).status_code == 422          # not yourself
    make_admin(app, "alice")
    assert c.c.post("/api/admin/users/alice/suspend", headers=c.h).status_code == 422          # not another admin
    assert c.c.post("/api/admin/users/nobody/suspend", headers=c.h).status_code == 404
    assert a.c.post("/api/admin/users/bobby/suspend", headers={}).status_code == 403           # CSRF still required


def test_registration_can_be_closed_and_reopened(app, ops):
    a, b, c = ops
    assert c.c.put("/api/admin/settings/registration", headers=c.h, json={"open": False}).status_code == 204
    r = register(new_client(app), "newcomer")
    assert r.status_code == 403 and "closed" in r.text
    assert c.c.get("/api/admin/overview").json()["service"]["registration_open"] is False
    assert c.c.put("/api/admin/settings/registration", headers=c.h, json={"open": True}).status_code == 204
    assert register(new_client(app), "newcomer").status_code == 201


def test_user_list_has_account_facts_only_and_paginates(app, ops):
    _, _, c = ops
    rows = c.c.get("/api/admin/users?limit=2").json()
    assert len(rows["items"]) == 2 and rows["has_more"] is True
    assert set(rows["items"][0]) == {"username", "created_at", "last_login_at", "suspended", "admin", "role"}
    assert [u["username"] for u in c.c.get("/api/admin/users?q=bo").json()["items"]] == ["bobby"]
    assert c.c.get("/api/admin/users?q=%25").json()["items"] == []                  # wildcards are not interpreted


def test_events_hold_no_content_and_errors_are_noted_once_a_minute(app, ops, monkeypatch):
    from fastapi.testclient import TestClient
    _, b, c = ops
    import app.services.chat as chat_svc
    monkeypatch.setattr(chat_svc, "list_chats", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("SECRET-PLAINTEXT-MARKER")))
    quiet = TestClient(app, raise_server_exceptions=False)
    quiet.cookies.set("tm_session", b.c.cookies.get("tm_session"))
    for _ in range(3):
        assert quiet.get("/api/chats").status_code == 500
    monkeypatch.undo()
    items = c.c.get("/api/admin/events").json()["items"]
    errs = [e for e in items if e["kind"] == "server_error"]
    assert len(errs) == 1 and errs[0]["detail"] == "RuntimeError" and "SECRET" not in json.dumps(items)


def test_event_purge_and_vocabulary(app):
    from datetime import timedelta
    from app.models import utcnow
    with app.state.session_factory() as db:
        admin_svc.record(db, "server_error", "", utcnow() - timedelta(days=45))
        admin_svc.record(db, "database_error", "")
        db.commit()
        assert admin_svc.purge_events(db) == 1
        with pytest.raises(ValueError):
            admin_svc.record(db, "free_text_kind")
        assert db.query(SecurityEvent).count() == 1


def test_traffic_counters_are_numbers_only(app, ops):
    _, _, c = ops
    t = c.c.get("/api/admin/overview").json()["traffic"]
    assert t["requests_since_start"] >= 1 and set(t["responses"]) == {"2xx", "3xx", "4xx", "5xx"}
    assert all(isinstance(v, (int, float, dict, type(None))) for v in t.values())
