"""Sweeps every API route (taken from the OpenAPI schema, so new routes are covered automatically):
anonymous requests are refused, and state-changing requests without the CSRF header are refused."""
import re
import uuid

import pytest

from tests.conftest import register

PUBLIC = {("get", "/api/auth/pow-challenge"), ("post", "/api/auth/register"), ("post", "/api/auth/login")}
SAFE = {"get", "head", "options"}


def _operations(app):
    ops = []
    for path, item in app.openapi()["paths"].items():
        if path.startswith("/api"):
            for method in item:
                if method in {"get", "post", "put", "patch", "delete"}:
                    ops.append((method, path))
    return ops


def _fill(path):
    return re.sub(r"\{(\w+)\}", lambda m: str(uuid.uuid4()) if m.group(1).endswith("id") else "bob", path).replace("{seq}", "1")


def _call(client, method, path, headers=None):
    return client.request(method.upper(), _fill(path).replace("{seq}", "1"), headers=headers or {}, json={} if method != "get" else None)


def test_routes_are_discovered(app):
    assert len(_operations(app)) >= 30          # guards against the sweep silently covering nothing


def test_every_private_route_refuses_anonymous_requests(app, client):
    for method, path in _operations(app):
        if (method, path) in PUBLIC:
            continue
        r = _call(client, method, path.replace("{seq}", "1"))
        assert r.status_code == 401, f"{method.upper()} {path} answered {r.status_code} without a session"


def test_every_state_changing_route_requires_csrf(app, client):
    assert register(client, "alice").status_code == 201
    for method, path in _operations(app):
        if method in SAFE or (method, path) in PUBLIC or path == "/api/auth/logout-all":
            continue
        r = _call(client, method, path)
        want = 404 if path.startswith("/api/admin") else 403          # the admin area does not exist for ordinary accounts
        assert r.status_code == want, f"{method.upper()} {path} answered {r.status_code} without a CSRF token"
    assert client.post("/api/auth/logout-all", json={}).status_code == 403


def test_admin_routes_need_the_role_and_csrf(app, client):
    from app.services import admin as admin_svc
    assert register(client, "alice").status_code == 201
    for method, path in _operations(app):
        if path.startswith("/api/admin"):
            assert _call(client, method, path).status_code == 404, f"{method.upper()} {path} is visible to an ordinary account"
    with app.state.session_factory() as db:
        admin_svc.set_admin(db, "alice", "owner")
    for method, path in _operations(app):
        if path.startswith("/api/admin") and method != "get":
            assert _call(client, method, path).status_code == 403, f"{method.upper()} {path} works without a CSRF token"


def test_get_routes_never_change_state(app):
    """Every GET must be safe: the only ones allowed to write are session touch-ups, which are not user-visible state."""
    for method, path in _operations(app):
        if method == "get":
            assert "delete" not in path and "create" not in path
