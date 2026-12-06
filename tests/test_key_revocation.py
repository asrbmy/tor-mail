"""Key revocation and key history (server side). The OpenPGP proof itself is verified by clients and tested in the browser tests."""
from tests.conftest import csrf, fake_pub, new_client, register, upload_key
from tests.test_mailbox import armor, trio  # noqa: F401  (trio is a fixture)

FPR = lambda tag: (tag.encode().hex().upper() * 40)[:40]  # noqa: E731


def revoke(who, tag="alice", code=200):
    c, h = who
    r = c.post("/api/keys/me/revoke", headers=h, json={"revocation_certificate": fake_pub(tag + "-revoked")})
    assert r.status_code == code, r.text
    return r


def test_revoked_key_stops_new_mail_and_lookups_say_revoked(trio):
    a, b = trio["alice"], trio["bobby"]
    assert b[0].get("/api/users/alice/key").status_code == 200
    assert revoke(a).json() == {"revoked": True, "fingerprint": FPR("alice")}
    r = b[0].get("/api/users/alice/key")
    assert r.status_code == 410 and r.json()["revoked"] is True and r.json()["fingerprint"] == FPR("alice")
    assert "alice-revoked" in r.json()["revocation_certificate"]
    assert b[0].get("/api/users/nobody-here/key").status_code == 404           # unknown stays 404
    # the server refuses to deliver to an account with no active key
    s = b[0].post("/api/messages", headers=b[1], json={"recipients": ["alice"], "ciphertext": armor("x")})
    assert s.status_code == 409 and "alice" in s.json()["detail"]
    assert a[0].get("/api/keys/me").status_code == 404                          # alice has no active key now
    assert a[0].get("/api/keys/me/backup").status_code == 404                   # (no backup was stored in this test)


def test_new_key_after_revocation_works_and_revoked_key_cannot_return(trio):
    a, b = trio["alice"], trio["bobby"]
    revoke(a)
    assert upload_key(a[0], a[1], tag="alice2").status_code == 200              # a fresh key
    assert b[0].get("/api/users/alice/key").json()["fingerprint"] == FPR("alice2")
    again = upload_key(a[0], a[1], tag="alice")                                 # the revoked key must stay dead
    assert again.status_code == 422 and "revoked" in again.json()["detail"]
    hist = a[0].get("/api/keys/me/history").json()["keys"]
    assert [(k["fingerprint"], k["active"], bool(k["revoked_at"])) for k in hist] == [(FPR("alice2"), True, False), (FPR("alice"), False, True)]


def test_revocation_validation_ownership_and_csrf(trio, app):
    a, m = trio["alice"], trio["mallory"]
    assert a[0].post("/api/keys/me/revoke", headers=a[1], json={"revocation_certificate": "not armored"}).status_code == 422
    priv = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PUBLIC KEY BLOCK-----"
    assert a[0].post("/api/keys/me/revoke", headers=a[1], json={"revocation_certificate": priv}).status_code == 422
    assert a[0].post("/api/keys/me/revoke", json={"revocation_certificate": fake_pub()}).status_code == 403
    assert new_client(app).post("/api/keys/me/revoke", json={"revocation_certificate": fake_pub()}).status_code in (401, 403)
    revoke(m, "mallory")                                                         # a user can only revoke their own key
    assert a[0].get("/api/keys/me").status_code == 200
    assert revoke(a, code=200) and a[0].post("/api/keys/me/revoke", headers=a[1], json={"revocation_certificate": fake_pub()}).status_code == 404   # nothing left to revoke


def test_server_backup_of_a_revoked_key_still_opens_old_mail(app):
    c = new_client(app)
    h = csrf(register(c, "carol"))
    backup = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nsealed\n-----END PGP PRIVATE KEY BLOCK-----"
    assert upload_key(c, h, tag="carol", backup=backup).status_code == 200
    revoke((c, h), "carol")
    assert "sealed" in c.get("/api/keys/me/backup").json()["encrypted_private_key"]
