"""Authenticator codes (TOTP) for administrators."""
import base64
import time

import pytest

from app.security import totp
from app.services import admin as admin_svc
from tests.conftest import PW, new_client
from tests.test_admin import make_admin
from tests.test_chat import trio  # noqa: F401  (fixture)

RFC_SECRET = base64.b32encode(b"12345678901234567890").decode().rstrip("=")


def test_rfc6238_test_vectors():
    assert totp._code(RFC_SECRET, 59 // 30, 8) == "94287082"
    assert totp._code(RFC_SECRET, 1111111109 // 30, 8) == "07081804"
    assert totp._code(RFC_SECRET, 20000000000 // 30, 8) == "65353130"


def test_verify_window_format_and_single_use():
    now = 1_700_000_000.0
    step = int(now // 30)
    good = totp._code(RFC_SECRET, step)
    assert totp.verify(RFC_SECRET, good, now, None) == step
    assert totp.verify(RFC_SECRET, good, now, step) is None                       # replay
    assert totp.verify(RFC_SECRET, totp._code(RFC_SECRET, step - 1), now, None) == step - 1       # clock drift of one step
    assert totp.verify(RFC_SECRET, totp._code(RFC_SECRET, step - 5), now, None) is None
    for bad in ("", "12345", "1234567", "abcdef", "12 34 5"):
        assert totp.verify(RFC_SECRET, bad, now, None) is None


def enrol(app, name):
    with app.state.session_factory() as db:
        make_admin(app, name, "owner")
        return admin_svc.mfa_enroll(db, app.state.settings, name)[0]


def login(app, name, **extra):
    return new_client(app).post("/api/auth/login", json={"username": name, "password": PW, **extra})


def test_login_needs_the_code_only_after_the_password_is_right(app, trio):
    secret = enrol(app, "alice")
    # wrong password: the same answer as for any account, nothing about a second factor
    r = new_client(app).post("/api/auth/login", json={"username": "alice", "password": "wrong password 12345"})
    assert r.status_code == 401 and r.json()["detail"] == "Invalid username or password"
    r = login(app, "alice")
    assert r.status_code == 401 and r.json()["detail"] == "mfa_required"
    assert "set-cookie" not in r.headers
    assert login(app, "alice", totp="000000").status_code == 401
    code = totp._code(secret, int(time.time() // 30))
    ok = login(app, "alice", totp=code)
    assert ok.status_code == 200
    assert login(app, "alice", totp=code).status_code == 401              # the same code cannot be used twice
    # ordinary accounts are unaffected
    assert login(app, "bobby").status_code == 200


def test_wrong_codes_are_throttled_even_though_the_password_is_right(app, trio):
    enrol(app, "alice")
    codes = [login(app, "alice", totp=f"{i:06d}").status_code for i in range(8)]
    assert codes[:5] == [401] * 5 and 429 in codes[5:]


def test_failed_second_factor_is_audited_without_the_code(app, trio):
    a, _, _ = trio
    secret = enrol(app, "alice")
    login(app, "alice", totp="123456")
    ok = login(app, "alice", totp=totp._code(secret, int(time.time() // 30)))
    assert ok.status_code == 200
    import json
    items = a.c.get("/api/admin/audit").json()["items"] if a.c.get("/api/admin/overview").status_code == 200 else []
    text = json.dumps(items)
    assert "123456" not in text and secret not in text


def test_require_admin_mfa_blocks_unenrolled_administrators(app, trio):
    a, b, _ = trio
    make_admin(app, "alice", "owner")
    app.state.settings.require_admin_mfa = True
    r = a.c.get("/api/admin/overview")
    assert r.status_code == 403 and "authenticator" in r.json()["detail"]
    assert b.c.get("/api/admin/overview").status_code == 404                 # ordinary accounts still see nothing
    with app.state.session_factory() as db:
        admin_svc.mfa_enroll(db, app.state.settings, "alice")
    assert a.c.get("/api/admin/overview").status_code == 200


def test_only_administrators_can_enrol_and_removal_clears_it(app, trio):
    import pytest
    with app.state.session_factory() as db:
        with pytest.raises(admin_svc.Refused):
            admin_svc.mfa_enroll(db, app.state.settings, "bobby")
    enrol(app, "alice")
    with app.state.session_factory() as db:
        admin_svc.mfa_remove(db, "alice")
    assert login(app, "alice").status_code == 200


# ---- authenticator secrets are sealed in the database ----------------------------------------------------


def _stored(app, name):
    from sqlalchemy import select
    from app.models import User
    with app.state.session_factory() as db:
        u = db.scalar(select(User).where(User.username == name))
        return u.id, u.totp_secret


def _code(secret):
    return totp._code(secret, int(time.time() // 30))


def test_the_database_never_holds_the_plain_authenticator_secret(app, trio):
    secret = enrol(app, "alice")
    _, stored = _stored(app, "alice")
    assert stored.startswith("v1:") and secret not in stored and len(stored) <= 255
    ok = login(app, "alice", totp=_code(secret))                       # and it still works for sign-in
    assert ok.status_code == 200


def test_old_plain_secrets_keep_working_and_are_sealed_on_next_login_or_by_the_command(app, trio):
    from sqlalchemy import update
    from app.models import User
    secret = enrol(app, "alice")
    with app.state.session_factory() as db:                            # simulate a value written before sealing existed
        db.execute(update(User).where(User.username == "alice").values(totp_secret=secret))
        db.commit()
    assert login(app, "alice", totp=_code(secret)).status_code == 200
    assert _stored(app, "alice")[1].startswith("v1:")                  # sealed by the successful login
    with app.state.session_factory() as db:
        db.execute(update(User).where(User.username == "alice").values(totp_secret=secret))
        db.commit()
    with app.state.session_factory() as db:
        assert admin_svc.mfa_seal_all(db, app.state.settings) == 1
        assert admin_svc.mfa_seal_all(db, app.state.settings) == 0     # nothing left to do
    assert _stored(app, "alice")[1].startswith("v1:")


def test_a_sealed_secret_does_not_open_with_another_key_or_on_another_account(app, trio):
    from sqlalchemy import update
    from app.models import User
    from app.security import secretbox
    secret = enrol(app, "alice")
    uid, stored = _stored(app, "alice")
    with pytest.raises(secretbox.CannotOpen):
        secretbox.open_sealed("a different server key, 40 characters long", "totp", str(uid), stored)
    with pytest.raises(secretbox.CannotOpen):
        secretbox.open_sealed(app.state.settings.secret_key, "totp", "someone-else", stored)
    with pytest.raises(secretbox.CannotOpen):
        secretbox.open_sealed(app.state.settings.secret_key, "totp", str(uid), stored[:-4] + "AAAA")
    # copied onto another administrator's row it must not let that account in with Alice's codes
    make_admin(app, "bobby", "owner")
    with app.state.session_factory() as db:
        db.execute(update(User).where(User.username == "bobby").values(totp_secret=stored))
        db.commit()
    assert login(app, "bobby", totp=_code(secret)).status_code == 401
    # changing the server key locks the factor rather than skipping it
    app.state.settings.secret_key = "z" * 40
    assert login(app, "alice", totp=_code(secret)).status_code == 401
