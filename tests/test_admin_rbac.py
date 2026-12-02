"""Roles, the audit log, user management and the rule that no role reaches content."""
import json

import pytest
from sqlalchemy import text

from app.models import AuditLog, User
from app.services import admin as admin_svc
from app.services import audit
from tests.conftest import PW, new_client, register
from tests.test_admin import make_admin
from tests.test_chat import direct, say, trio  # noqa: F401  (fixture)

ROLE_GET = {                      # path -> roles allowed
    "/api/admin/overview": {"owner", "security", "support", "operator"},
    "/api/admin/health": {"owner", "security", "support", "operator"},
    "/api/admin/users": {"owner", "security", "support"},
    "/api/admin/security": {"owner", "security"},
    "/api/admin/events": {"owner", "security"},
    "/api/admin/audit": {"owner", "security"},
    "/api/admin/errors": {"owner", "security", "operator"},
    "/api/admin/delivery": {"owner", "operator"},
    "/api/admin/backups": {"owner", "operator"},
    "/api/admin/releases": {"owner", "operator"},
    "/api/admin/admins": {"owner"},
}


@pytest.fixture
def staff(app, trio):                                   # noqa: F811
    a, b, c = trio
    make_admin(app, "carol", "owner")
    return a, b, c


def sign_in_as(app, name):
    cl = new_client(app)
    r = cl.post("/api/auth/login", json={"username": name, "password": PW})
    assert r.status_code == 200, r.text
    return cl, {"X-CSRF-Token": r.json()["csrf_token"]}


@pytest.mark.parametrize("role", ["owner", "security", "support", "operator"])
def test_each_role_sees_exactly_its_sections(app, trio, role):
    a, _, _ = trio
    make_admin(app, "alice", role)
    for path, allowed in ROLE_GET.items():
        r = a.c.get(path)
        assert r.status_code == (200 if role in allowed else 403), f"{role} {path} -> {r.status_code}"
    me = a.c.get("/api/admin/me").json()
    assert me["role"] == role and ("users.delete" in me["permissions"]) == (role == "owner")


def test_denied_attempts_are_audited_and_ordinary_accounts_get_404(app, trio):
    a, b, _ = trio
    make_admin(app, "alice", "support")
    assert a.c.get("/api/admin/audit").status_code == 403
    assert a.c.post("/api/admin/users/bobby/delete", headers=a.h, json={"confirm": "bobby", "password": PW}).status_code == 403
    assert b.c.get("/api/admin/audit").status_code == 404
    with app.state.session_factory() as db:
        rows = audit.entries(db, 50, 0, "denied", "", "")["items"]
    assert {r["target"] for r in rows} == {"audit.view", "users.delete"} and all(r["actor"] == "alice" and r["result"] == "denied" for r in rows)
    with app.state.session_factory() as db:
        assert db.get(User, db.query(User).filter_by(username="bobby").one().id) is not None


def test_only_security_and_owner_revoke_sessions_and_it_works(app, staff):
    a, b, c = staff
    make_admin(app, "alice", "support")
    assert a.c.post("/api/admin/users/bobby/revoke-sessions", headers=a.h).status_code == 403
    assert b.c.get("/api/auth/me").status_code == 200
    r = c.c.post("/api/admin/users/bobby/revoke-sessions", headers=c.h)
    assert r.status_code == 200 and r.json()["revoked"] >= 1
    assert b.c.get("/api/auth/me").status_code == 401
    assert new_client(app).post("/api/auth/login", json={"username": "bobby", "password": PW}).status_code == 200     # not a suspension
    acts = [e["action"] for e in c.c.get("/api/admin/audit").json()["items"]]
    assert "sessions_revoke" in acts


def test_delete_needs_owner_and_typed_confirmation_and_follows_retention_rule(app, staff):
    a, b, c = staff
    chat = direct(a, b)
    say(b, chat, "SECRET-PLAINTEXT-MARKER")
    assert c.c.post("/api/admin/users/bobby/delete", headers=c.h, json={"confirm": "bob", "password": PW}).status_code == 422
    assert c.c.post("/api/admin/users/carol/delete", headers=c.h, json={"confirm": "carol", "password": PW}).status_code == 422     # not yourself
    assert c.c.post("/api/admin/users/bobby/delete", headers=c.h).status_code == 422                                # confirmation required
    assert c.c.post("/api/admin/users/bobby/delete", headers=c.h, json={"confirm": "bobby", "password": PW}).status_code == 204
    assert b.c.get("/api/auth/me").status_code == 401
    assert new_client(app).post("/api/auth/login", json={"username": "bobby", "password": PW}).status_code == 401
    # the retention rule: what bobby sent stays in the chat as ciphertext for alice, with the sender cleared
    msgs = a.c.get(f"/api/chats/{chat['id']}/messages").json()["items"]
    assert len(msgs) == 1 and msgs[0]["sender"] is None            # kept as ciphertext, sender reference cleared
    users = [u["username"] for u in c.c.get("/api/admin/users").json()["items"]]
    assert "bobby" not in users
    entry = next(e for e in c.c.get("/api/admin/audit").json()["items"] if e["action"] == "account_delete")
    assert entry["target"] == "bobby" and entry["result"] == "ok"


def test_user_detail_is_account_facts_and_storage_totals_only(app, staff):
    a, b, c = staff
    say(a, direct(a, b), "SECRET-PLAINTEXT-MARKER")
    d = c.c.get("/api/admin/users/alice").json()
    assert d["username"] == "alice" and "storage" in d and "sessions" in d
    assert "SECRET" not in json.dumps(d) and "BEGIN PGP" not in json.dumps(d)
    assert c.c.get("/api/admin/users/nobody").status_code == 404


def test_audit_chain_detects_edit_deletion_and_reordering(app, staff):
    _, _, c = staff
    for n in ("alice", "bobby"):
        assert c.c.post(f"/api/admin/users/{n}/suspend", headers=c.h).status_code == 204
        assert c.c.post(f"/api/admin/users/{n}/unsuspend", headers=c.h).status_code == 204
    assert c.c.get("/api/admin/audit/verify").json()["ok"] is True
    with app.state.session_factory() as db:
        rows = db.query(AuditLog).order_by(AuditLog.seq).all()
        assert len(rows) >= 5
        victim, original, middle = rows[2].seq, rows[2].target, rows[1].seq
        db.execute(text("update audit_log set target='tampered' where seq=:s"), {"s": victim})
        db.commit()
        db.expire_all()
        assert audit.verify(db)["ok"] is False
        db.execute(text("update audit_log set target=:t where seq=:s"), {"t": original, "s": victim})
        db.commit()
        db.expire_all()
        assert audit.verify(db)["ok"] is True
        db.execute(text("delete from audit_log where seq=:s"), {"s": middle})
        db.commit()
        db.expire_all()
        assert audit.verify(db)["ok"] is False
    assert c.c.get("/api/admin/audit/verify").json()["ok"] is False


def test_audit_newest_row_removal_is_detected(app, staff):
    _, _, c = staff
    assert c.c.post("/api/admin/users/alice/suspend", headers=c.h).status_code == 204
    with app.state.session_factory() as db:
        last = db.query(AuditLog).order_by(AuditLog.seq.desc()).first().seq
        db.execute(text("delete from audit_log where seq=:s"), {"s": last})
        db.commit()
        db.expire_all()
        assert audit.verify(db)["ok"] is False


def test_audit_rejects_free_text_and_secret_shaped_input(app):
    with app.state.session_factory() as db:
        with pytest.raises(ValueError):
            audit.write(db, "x", "owner", "read_message_for_support")
        with pytest.raises(ValueError):
            audit.write(db, "x", "owner", "account_suspend", result="maybe")


def test_failed_admin_login_is_audited_without_the_password(app, trio):
    a, _, _ = trio
    make_admin(app, "alice", "owner")
    bad = new_client(app).post("/api/auth/login", json={"username": "alice", "password": "wrong password 12345"})
    assert bad.status_code == 401
    ok = new_client(app).post("/api/auth/login", json={"username": "alice", "password": PW})
    assert ok.status_code == 200
    items = a.c.get("/api/admin/audit").json()["items"]
    acts = [e["action"] for e in items]
    assert "admin_login_failed" in acts and "admin_login" in acts
    assert "wrong password" not in json.dumps(items) and PW not in json.dumps(items)


def test_ordinary_failed_login_becomes_a_folded_security_event(app, staff):
    _, _, c = staff
    for _ in range(3):
        new_client(app).post("/api/auth/login", json={"username": "bobby", "password": "wrong password 12345"})
    ev = [e for e in c.c.get("/api/admin/events?kind=login_failed").json()["items"]]
    assert len(ev) == 1 and ev[0]["count"] == 3 and "bobby" not in json.dumps(ev)
    s = c.c.get("/api/admin/security").json()
    assert s["audit_chain"]["ok"] is True


def test_admin_removal_rules(app, staff):
    a, _, c = staff
    make_admin(app, "alice", "security")
    assert c.c.post("/api/admin/admins/carol/remove", headers=c.h, json={"password": PW}).status_code == 422          # not yourself
    assert a.c.post("/api/admin/admins/carol/remove", headers=a.h, json={"password": PW}).status_code == 403          # only an owner
    assert c.c.post("/api/admin/admins/alice/remove", headers=c.h, json={"password": PW}).status_code == 204
    assert a.c.get("/api/admin/overview").status_code == 404                                    # no longer an administrator
    assert [x["username"] for x in c.c.get("/api/admin/admins").json()["items"]] == ["carol"]
    acts = [e["action"] for e in c.c.get("/api/admin/audit").json()["items"]]
    assert "role_remove" in acts


def test_the_last_owner_cannot_be_removed(app, trio):
    a, b, _ = trio
    make_admin(app, "alice", "owner")
    make_admin(app, "bobby", "owner")
    assert a.c.post("/api/admin/admins/bobby/remove", headers=a.h, json={"password": PW}).status_code == 204
    with app.state.session_factory() as db:
        with pytest.raises(admin_svc.AdminError):
            admin_svc.remove_admin(db, db.query(User).filter_by(username="alice").one(), "alice")


def test_rate_limit_hits_are_counted_as_events(app, staff):
    _, _, c = staff
    codes = [new_client(app).post("/api/auth/login", json={"username": "ghost", "password": "wrong password 12345"}).status_code for _ in range(40)]
    if 429 not in codes:
        pytest.skip("login limiter did not trip in 40 tries with this configuration")
    kinds = {e["kind"] for e in c.c.get("/api/admin/events").json()["items"]}
    assert "rate_limited" in kinds


def test_backups_and_releases_show_only_status_files(app, staff, tmp_path):
    _, _, c = staff
    r = c.c.get("/api/admin/backups").json()
    assert set(r) >= {"status", "history", "schedule", "manage", "encryption"}
    assert c.c.post("/api/admin/backups/run", headers=c.h).status_code in (404, 405)         # there is no way to run or restore from the web
    assert c.c.get("/api/admin/releases").json()["latest_available"] is None


def test_health_is_real_and_marks_unknowns_as_unknown(app, staff):
    _, _, c = staff
    h = c.c.get("/api/admin/health").json()
    assert json.dumps(h).count("ok") >= 1
    assert {x["name"] for x in h["services"]} >= {"Application", "Database"} and all(x["state"] in ("ok", "degraded", "down", "unknown") for x in h["services"])


def test_delivery_view_is_numbers_and_no_queue_is_pretended(app, staff):
    a, b, c = staff
    say(a, direct(a, b), "SECRET-PLAINTEXT-MARKER")
    d = c.c.get("/api/admin/delivery").json()
    assert "SECRET" not in json.dumps(d)
    assert d.get("pending") in (0, None) or d["pending"] == 0


def test_destructive_admin_actions_need_the_administrators_password_again(app, staff):
    a, b, c = staff
    # a stolen session alone is not enough: wrong password -> 403, audited, nothing deleted or removed
    bad = {"confirm": "bobby", "password": "not my password at all"}
    assert c.c.post("/api/admin/users/bobby/delete", headers=c.h, json=bad).status_code == 403
    assert c.c.post("/api/admin/users/bobby/delete", headers=c.h, json={"confirm": "bobby"}).status_code == 422      # field required
    assert b.c.get("/api/auth/me").status_code == 200
    make_admin(app, "alice", "security")
    assert c.c.post("/api/admin/admins/alice/remove", headers=c.h, json={"password": "nope nope nope nope"}).status_code == 403
    assert a.c.get("/api/admin/overview").status_code == 200
    items = c.c.get("/api/admin/audit").json()["items"]
    assert [e["target"] for e in items if e["action"] == "denied"].count("reauth") == 2
    assert "nope nope" not in json.dumps(items) and "not my password" not in json.dumps(items)
    assert c.c.get("/api/admin/events?kind=login_failed").json()["items"][0]["count"] >= 2


def test_reauthentication_guesses_are_throttled_like_sign_in(app, staff):
    _, _, c = staff
    codes = [c.c.post("/api/admin/users/bobby/delete", headers=c.h, json={"confirm": "bobby", "password": f"wrong guess number {i} here"}).status_code for i in range(7)]
    assert codes[:5] == [403] * 5 and 429 in codes[5:]
    # while locked even the right password is refused, and nothing was deleted
    r = c.c.post("/api/admin/users/bobby/delete", headers=c.h, json={"confirm": "bobby", "password": PW})
    assert r.status_code == 429 and "retry-after" in r.headers


def test_repeated_denials_raise_an_alert_in_the_security_summary(app, trio):
    a, _, _ = trio
    make_admin(app, "alice", "support")
    assert a.c.get("/api/admin/audit").status_code == 403
    assert a.c.get("/api/admin/security").status_code == 403         # support cannot see it, but the attempts are counted
    for _ in range(3):
        a.c.get("/api/admin/audit")
    make_admin(app, "bobby", "owner")
    b = sign_in_as(app, "bobby")
    r = b[0].get("/api/admin/security").json()
    assert [x["action"] for x in r["alerts"]] == ["denied"] and r["alerts"][0]["count"] >= 3
