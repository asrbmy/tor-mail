"""Federation administration: permissions, re-authentication, audit, and that nothing private appears."""
import pytest

from app.federation import identity
from app.models import FederationJob, Message, User
from tests.conftest import PW, csrf, register
from tests.test_federation_identity import A, B

CASES = [("owner", 200), ("security", 200), ("operator", 200), ("support", 403)]


def make_admin(app, client, name, role):
    register(client, name)
    with app.state.session_factory() as db:
        u = db.query(User).filter_by(username=name).one()
        u.is_admin, u.admin_role = True, role
        db.commit()
    r = client.post("/api/auth/login", json={"username": name, "password": PW})
    return {"X-CSRF-Token": r.json()["csrf_token"]}


def test_view_permissions_by_role(app):
    from fastapi.testclient import TestClient
    for i, (role, code) in enumerate(CASES):
        c = TestClient(app)
        make_admin(app, c, f"admin{i}", role)
        assert c.get("/api/admin/federation").status_code == code, role
        assert c.get("/api/admin/federation/jobs").status_code == code, role


def test_manage_needs_owner_and_password_and_is_audited(app):
    from fastapi.testclient import TestClient
    peer = identity.ServerIdentity.generate()
    owner, sec = TestClient(app), TestClient(app)
    h_owner = make_admin(app, owner, "boss", "owner")
    h_sec = make_admin(app, sec, "guard", "security")
    body = {"onion": A, "public_key": identity.public_b64(peer.public_raw), "note": "friend", "password": PW}
    assert sec.post("/api/admin/federation/servers", json=body, headers=h_sec).status_code == 403          # security may view, not manage
    assert owner.post("/api/admin/federation/servers", json={**body, "password": "wrong password!"}, headers=h_owner).status_code == 403
    r = owner.post("/api/admin/federation/servers", json=body, headers=h_owner)
    assert r.status_code == 201 and r.json()["status"] == "pending"
    assert owner.post("/api/admin/federation/servers", json=body, headers=h_owner).status_code == 422       # duplicate
    url = f"/api/admin/federation/servers/{A}/approve"
    assert owner.post(url, json={"fingerprint": "00" * 32, "password": PW}, headers=h_owner).status_code == 422
    assert owner.post(url, json={"fingerprint": peer.fingerprint, "password": PW}, headers=h_owner).json()["status"] == "trusted"
    v = owner.get("/api/admin/federation").json()
    assert v["servers"][0]["status"] == "trusted" and v["servers"][0]["onion"] == A and v["enabled"] is False
    assert owner.post(f"/api/admin/federation/servers/{A}/block", json={"password": PW}, headers=h_owner).json()["status"] == "blocked"
    r = owner.post("/api/admin/federation/servers", json=body, headers=h_owner)                               # deliberate re-add
    assert r.status_code == 201 and r.json()["status"] == "pending"
    assert owner.post(f"/api/admin/federation/servers/{A}/revoke", json={"password": PW}, headers=h_owner).json()["status"] == "revoked"
    assert owner.post("/api/admin/federation/servers/not-an-onion/revoke", json={"password": PW}, headers=h_owner).status_code == 422
    log = owner.get("/api/admin/audit").json()
    actions = [e["action"] for e in log["items"]]
    assert {"fed_server_add", "fed_server_approve", "fed_server_block", "fed_server_revoke"} <= set(actions)
    assert owner.get("/api/admin/audit/verify").json()["ok"] is True


def test_jobs_view_has_no_message_content_or_recipients(app):
    from fastapi.testclient import TestClient
    from app.models.base import utcnow
    c = TestClient(app)
    h = make_admin(app, c, "boss", "owner")
    with app.state.session_factory() as db:
        m = Message(sender_id=None, ciphertext=b"-----BEGIN PGP MESSAGE-----\nSECRETBODY\n-----END PGP MESSAGE-----", size_bytes=10)
        db.add(m)
        db.flush()
        db.add(FederationJob(message_id=m.id, server=B, recipients='["secretrecipient"]', status="dead", attempts=12,
                             next_attempt_at=utcnow(), last_error="unreachable"))
        db.commit()
    r = c.get("/api/admin/federation/jobs?status=dead")
    assert r.status_code == 200 and r.json()["jobs"][0]["last_error"] == "unreachable"
    assert "SECRETBODY" not in r.text and "secretrecipient" not in r.text
    assert c.get("/api/admin/federation/jobs?status=bogus").status_code == 422


def test_health_reports_federation_off_down_and_ok(app):
    import socket
    import threading

    from app.services import admin as svc
    from app.models import FederationJob
    from app.models.base import utcnow
    st = app.state
    with st.session_factory() as db:
        assert svc._federation_health(db, st) == {"name": "Federation", "state": "ok", "detail": "off (standalone server)"}
        enabled = type("S", (), {"settings": st.settings.model_copy(update={"federation_enabled": True, "federation_socks_proxy": "socks5h://127.0.0.1:1"}),
                                 "federation_worker": None})()
        assert svc._federation_health(db, enabled)["detail"] == "delivery worker is not running"
        alive = threading.Thread(target=lambda: threading.Event().wait(5), daemon=True)
        alive.start()
        enabled.federation_worker = alive
        assert "SOCKS port not reachable" in svc._federation_health(db, enabled)["detail"]       # nothing listens on port 1
        with socket.socket() as srv:
            srv.bind(("127.0.0.1", 0)); srv.listen(1)
            enabled.settings = enabled.settings.model_copy(update={"federation_socks_proxy": f"socks5h://127.0.0.1:{srv.getsockname()[1]}"})
            assert svc._federation_health(db, enabled)["state"] == "ok"
            from app.models import Message
            m = Message(sender_id=None, ciphertext=b"x", size_bytes=1)
            db.add(m); db.flush()
            db.add(FederationJob(message_id=m.id, server="x.onion", recipients="[]", status="dead", attempts=12, next_attempt_at=utcnow()))
            db.commit()
            h = svc._federation_health(db, enabled)
            assert h["state"] == "degraded" and h["detail"] == "1 undeliverable message(s)"


def test_retry_and_purge_dead_jobs_need_owner_and_password_and_are_audited(app):
    from fastapi.testclient import TestClient
    from app.models.base import utcnow
    owner, sec = TestClient(app), TestClient(app)
    h = make_admin(app, owner, "boss", "owner")
    hs = make_admin(app, sec, "guard", "security")
    with app.state.session_factory() as db:
        m = Message(sender_id=None, ciphertext=b"-----BEGIN PGP MESSAGE-----\nX\n-----END PGP MESSAGE-----", size_bytes=10)
        db.add(m); db.flush()
        for srv in (A, B):
            db.add(FederationJob(message_id=m.id, server=srv, recipients='["x"]', status="dead", attempts=12, next_attempt_at=utcnow(), last_error="unreachable"))
        db.commit()
    assert sec.post("/api/admin/federation/jobs/retry", json={"password": PW}, headers=hs).status_code == 403
    assert owner.post("/api/admin/federation/jobs/retry", json={"password": "wrong password!"}, headers=h).status_code == 403
    assert owner.post("/api/admin/federation/jobs/retry", json={"server": "nope", "password": PW}, headers=h).status_code == 422
    r = owner.post("/api/admin/federation/jobs/retry", json={"server": A, "password": PW}, headers=h)
    assert r.json() == {"requeued": 1}
    jobs = {j["server"]: j for j in owner.get("/api/admin/federation/jobs").json()["jobs"]}
    assert jobs[A]["status"] == "queued" and jobs[A]["attempts"] == 0 and jobs[B]["status"] == "dead"
    assert owner.post("/api/admin/federation/jobs/purge", json={"password": PW}, headers=h).json() == {"purged": 1}
    assert [j["server"] for j in owner.get("/api/admin/federation/jobs").json()["jobs"]] == [A]
    actions = [e["action"] for e in owner.get("/api/admin/audit").json()["items"]]
    assert "fed_job_retry" in actions and "fed_job_purge" in actions and owner.get("/api/admin/audit/verify").json()["ok"] is True
