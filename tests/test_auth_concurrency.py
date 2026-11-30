"""Password hashing is capped so a burst of sign-ins cannot exhaust memory, and the cap sheds load with 503."""
import threading
import time

import pytest

from app.config import Settings
from app.security.passwords import AuthBusy, PasswordService


def svc(**kw):
    return PasswordService(Settings(_env_file=None, env="test", secret_key="k" * 40, argon2_time_cost=1, argon2_memory_kib=64,
                                    argon2_parallelism=1, **kw))


def test_never_more_hashes_at_once_than_the_cap():
    s = svc(auth_max_concurrent=2, auth_queue_timeout_seconds=30)
    running, peak, lock = 0, 0, threading.Lock()
    real_ph = s._ph

    def spy(pw):
        nonlocal running, peak
        with lock:
            running += 1
            peak = max(peak, running)
        time.sleep(0.05)
        try:
            return real_ph.hash(pw)
        finally:
            with lock:
                running -= 1

    class Proxy:
        hash = staticmethod(spy)
    s._ph = Proxy()
    threads = [threading.Thread(target=s.hash, args=("pw",)) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert peak == 2


def test_overload_raises_busy_instead_of_hanging():
    s = svc(auth_max_concurrent=1, auth_queue_timeout_seconds=0.1)
    assert s._slots.acquire(timeout=1)
    try:
        with pytest.raises(AuthBusy):
            s.hash("pw")
        with pytest.raises(AuthBusy):
            s.verify(None, "pw")          # unknown-user path is limited too, so it cannot be used to burn CPU for free
    finally:
        s._slots.release()
    assert s.verify(s.hash("pw"), "pw") is True      # recovers


def test_login_answers_503_with_retry_after_when_hashing_is_saturated(app, client):
    from tests.conftest import register
    assert register(client, "alice").status_code == 201
    slots = app.state.passwords._slots
    app.state.passwords._wait = 0.1
    held = [slots.acquire(timeout=1) for _ in range(4)]
    try:
        r = client.post("/api/auth/login", json={"username": "alice", "password": "whatever long password"})
        assert r.status_code == 503 and r.headers["retry-after"] == "5"
    finally:
        for _ in held:
            slots.release()
    assert client.post("/api/auth/login", json={"username": "alice", "password": "wrong password 12345"}).status_code == 401
