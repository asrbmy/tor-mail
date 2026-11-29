"""Probes for classic web flaws against the real app: traversal, error disclosure, methods, CORS, headers on errors."""
import pytest

from tests.conftest import csrf, register


@pytest.mark.parametrize("path", [
    "/static/../app/config.py", "/static/%2e%2e/app/config.py", "/static/..%2fapp%2fconfig.py", "/static/%2e%2e%2fapp%2fmain.py",
    "/static//etc/passwd", "/static/js/../../main.py", "/static\\..\\app\\config.py",
])
def test_static_traversal_is_blocked(client, path):
    r = client.get(path)
    assert r.status_code in (400, 404)
    assert "Settings" not in r.text and "create_app" not in r.text and "root:" not in r.text


def test_docs_and_schema_are_off_in_production(settings):
    from fastapi.testclient import TestClient
    from app.main import create_app
    prod = settings.model_copy(update={"env": "production"})            # skip validators: only the docs switch matters here
    c = TestClient(create_app(prod))
    for path in ("/docs", "/openapi.json", "/redoc"):
        assert c.get(path).status_code == 404


def test_errors_do_not_leak_internals(client):
    for r in (client.get("/api/nope"), client.get("/chats/not-a-uuid"), client.post("/api/auth/login", content=b"{", headers={"content-type": "application/json"}),
              client.get("/api/chats/xyz/messages")):
        body = r.text
        assert "Traceback" not in body and "/home/" not in body and "sqlalchemy" not in body.lower() and "uvicorn" not in body.lower()
        assert "server" not in {k.lower() for k in r.headers}
        assert r.headers["x-content-type-options"] == "nosniff" and "frame-ancestors 'none'" in r.headers["content-security-policy"]


def test_validation_errors_never_echo_passwords(client):
    r = client.post("/api/auth/login", json={"username": "alice", "password": "S3cret-value-123", "extra": 1})
    assert r.status_code == 422 and "S3cret-value-123" not in r.text


def test_no_cors_headers_and_preflight_is_not_allowed(client):
    r = client.options("/api/auth/login", headers={"Origin": "http://evil.example", "Access-Control-Request-Method": "POST"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}
    r = client.get("/api/auth/pow-challenge", headers={"Origin": "http://evil.example"})
    assert "access-control-allow-origin" not in {k.lower() for k in r.headers}


def test_api_responses_are_not_cacheable_or_compressed(client):
    r = client.get("/api/auth/pow-challenge", headers={"Accept-Encoding": "gzip"})
    assert r.headers["cache-control"] == "no-store" and "content-encoding" not in r.headers


def test_session_cookie_flags_and_rotation(app):
    from fastapi.testclient import TestClient
    c = TestClient(app)
    reg = register(c, "alice")
    cookie = reg.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    old = c.cookies.get("tm_session")
    r = c.post("/api/auth/login", json={"username": "alice", "password": "correct horse 7 battery"})
    assert r.status_code == 200 and c.cookies.get("tm_session") != old
    other = TestClient(app)
    other.cookies.set("tm_session", old)                                   # the replaced session must be dead
    assert other.get("/api/auth/me").status_code == 401


def test_logout_invalidates_the_token_server_side(app):
    from fastapi.testclient import TestClient
    c = TestClient(app)
    h = csrf(register(c, "alice"))
    token = c.cookies.get("tm_session")
    assert c.post("/api/auth/logout", headers=h).status_code == 204
    thief = TestClient(app)
    thief.cookies.set("tm_session", token)
    assert thief.get("/api/auth/me").status_code == 401


def test_csrf_token_of_one_session_is_useless_in_another(app):
    from fastapi.testclient import TestClient
    a, b = TestClient(app), TestClient(app)
    ha = csrf(register(a, "alice"))
    register(b, "bobby")
    assert b.post("/api/auth/logout-all", headers=ha).status_code == 403


def test_username_enumeration_responses_match(client):
    register(client, "alice")
    fresh = type(client)(client.app)
    known = fresh.post("/api/auth/login", json={"username": "alice", "password": "wrong password 123"})
    unknown = fresh.post("/api/auth/login", json={"username": "nobody-here", "password": "wrong password 123"})
    assert (known.status_code, known.json()) == (unknown.status_code, unknown.json())
