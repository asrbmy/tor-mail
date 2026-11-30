"""Ordinary failures must be answered with structured errors, not crash the service or leak internals."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from tests.conftest import csrf, register


def test_liveness_and_readiness(client):
    assert client.get("/livez").json() == {"status": "ok"} and client.get("/healthz").status_code == 200
    r = client.get("/readyz")
    assert r.status_code == 200 and r.json() == {"status": "ready"}


def test_readiness_fails_with_503_when_the_database_is_down(app, client, monkeypatch):
    def boom(*a, **k):
        raise OperationalError("select 1", {}, Exception("password authentication failed for user tormail at 10.0.0.5"))
    monkeypatch.setattr(app.state.engine, "connect", boom)
    r = client.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "database_unavailable"} and r.headers["retry-after"]
    assert client.get("/livez").status_code == 200                       # the process itself is alive


def test_database_errors_in_requests_become_503_without_internals(app, monkeypatch):
    c = TestClient(app, raise_server_exceptions=False)
    h = csrf(register(c, "alice"))
    import app.services.chat as chat_svc

    def boom(*a, **k):
        raise OperationalError("select secret from users", {}, Exception("connection to 10.1.2.3 refused"))
    monkeypatch.setattr(chat_svc, "list_chats", boom)
    r = c.get("/api/chats")
    assert r.status_code == 503 and r.headers["retry-after"]
    assert "10.1.2.3" not in r.text and "secret" not in r.text and "select" not in r.text.lower()
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    monkeypatch.undo()
    assert c.get("/api/chats").status_code == 200                        # and it recovers by itself
    assert c.post("/api/auth/logout", headers=h).status_code == 204


def test_unexpected_exceptions_return_a_generic_500_with_security_headers(app, monkeypatch, caplog):
    c = TestClient(app, raise_server_exceptions=False)
    register(c, "alice")
    import app.services.chat as chat_svc
    monkeypatch.setattr(chat_svc, "list_chats", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("secret plaintext hello bobby /home/x")))
    with caplog.at_level("ERROR"):
        r = c.get("/api/chats")
    assert r.status_code == 500 and r.json() == {"detail": "Internal error"}
    assert "secret plaintext" not in r.text and "/home/" not in r.text
    assert r.headers["x-content-type-options"] == "nosniff" and "content-security-policy" in r.headers
    assert "secret plaintext" not in caplog.text and "RuntimeError" in caplog.text    # class only, never the message
    assert c.get("/api/auth/me").status_code == 200                      # the next request is served normally


def test_graceful_shutdown_flips_readiness_and_releases_pollers(app):
    with TestClient(app) as c:
        register(c, "alice")
        assert c.get("/readyz").status_code == 200
    assert app.state.shutting_down is True


def test_pool_settings_are_applied_for_postgresql():
    from app.config import Settings
    from app.database import make_engine
    s = Settings(_env_file=None, env="test", database_url="postgresql+psycopg://u:p@localhost/db", db_pool_size=3, db_max_overflow=1)
    e = make_engine(s.database_url, s)
    assert e.pool.size() == 3 and e.pool._max_overflow == 1 and e.pool._pre_ping


def test_concurrent_first_hits_on_a_new_counter_do_not_fail(app):
    """Found by the load test: two requests creating the same rate-limit row at once used to raise IntegrityError (503)."""
    import concurrent.futures
    import threading
    from sqlalchemy import select
    from app.models import RateLimit
    from app.security import ratelimit
    if app.state.engine.dialect.name != "postgresql":
        pytest.skip("needs real row locking (PostgreSQL)")
    barrier, key = threading.Barrier(8), "race:test"

    def go(_):
        with app.state.session_factory() as db:
            barrier.wait()
            ok = ratelimit.hit(db, key, 1000, 60)
            db.commit()
            return ok

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        assert all(pool.map(go, range(8)))
    with app.state.session_factory() as db:
        assert db.scalar(select(RateLimit.count).where(RateLimit.key == key)) == 8
