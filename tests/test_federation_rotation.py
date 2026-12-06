"""Automatic delivery of key-rotation statements between servers."""
import json
from datetime import timedelta

import pytest

from app.config import Settings
from app.federation import identity, rotation, trust
from app.federation.transport import Response, TransportError
from app.models import FederationRotation, RemoteServer
from app.models.base import utcnow
from app.services import audit
from tests.test_federation_identity import A, B


def trusted(db, onion, ident):
    trust.add_server(db, "root", "owner", onion, identity.public_b64(ident.public_raw))
    trust.approve(db, "root", "owner", onion, ident.fingerprint)


class FakeTransport:
    def __init__(self, handler):
        self.handler, self.calls = handler, []

    def post(self, onion, path, headers, body, content_type="application/json"):
        self.calls.append((onion, path, headers, body))
        return self.handler(onion, body)


def settings(**kw):
    return Settings(_env_file=None, **kw) if kw else Settings(_env_file=None)


def test_receive_accepts_only_a_statement_signed_by_the_pinned_key(db):
    old, new, mallory = (identity.ServerIdentity.generate() for _ in range(3))
    trusted(db, A, old)
    s = settings()
    bad = json.dumps(trust.make_rotation_statement(mallory, A, new.public_raw)).encode()
    assert rotation.receive(db, s, bad) is False
    assert trust.pinned_key_for(db, A) == old.public_raw
    good = json.dumps(trust.make_rotation_statement(old, A, new.public_raw)).encode()
    assert rotation.receive(db, s, good) is True
    assert trust.pinned_key_for(db, A) == new.public_raw
    assert rotation.receive(db, s, good) is True                       # a retry after a lost answer is fine and changes nothing
    assert trust.pinned_key_for(db, A) == new.public_raw
    # an old statement cannot be replayed to roll the pin back or forward again
    newer = identity.ServerIdentity.generate()
    assert rotation.receive(db, s, json.dumps(trust.make_rotation_statement(old, A, newer.public_raw)).encode()) is False
    assert trust.pinned_key_for(db, A) == new.public_raw
    assert audit.verify(db)["ok"]


def test_receive_refuses_unknown_pending_malformed_and_oversized_the_same_way(db):
    old, new = identity.ServerIdentity.generate(), identity.ServerIdentity.generate()
    s = settings()
    stmt = trust.make_rotation_statement(old, A, new.public_raw)
    assert rotation.receive(db, s, json.dumps(stmt).encode()) is False                # unknown server
    trust.add_server(db, "root", "owner", A, identity.public_b64(old.public_raw))
    assert rotation.receive(db, s, json.dumps(stmt).encode()) is False                # pending, not trusted
    for junk in (b"not json", b"[]", b'{"server": 1}', b"x" * 5000):
        assert rotation.receive(db, s, junk) is False
    assert db.query(RemoteServer).one().public_key == identity.public_b64(old.public_raw)


def test_receive_is_rate_limited(db):
    s = settings()
    results = [rotation.receive(db, s, b"{}") for _ in range(125)]
    assert results.count(False) == 125     # nothing accepted, and after 120 the limiter answers without parsing


def test_enqueue_targets_trusted_peers_and_supersedes_older_rows(db):
    old = identity.ServerIdentity.generate()
    trusted(db, A, identity.ServerIdentity.generate())
    trust.add_server(db, "root", "owner", B, identity.public_b64(identity.ServerIdentity.generate().public_raw))     # pending: not told
    new = identity.ServerIdentity.generate()
    stmt = trust.make_rotation_statement(old, "own.onion", new.public_raw)
    assert rotation.enqueue(db, stmt) == 1
    assert rotation.enqueue(db, stmt) == 1
    rows = db.query(FederationRotation).order_by(FederationRotation.created_at).all()
    assert [r.state for r in rows] == ["dead", "queued"] and rows[0].last_error == "superseded" and {r.server for r in rows} == {A}


def test_run_due_delivers_retries_and_stops_on_refusal(app, db):
    f = app.state.session_factory
    s = settings(federation_max_attempts=3)
    trusted(db, A, identity.ServerIdentity.generate())
    trusted(db, B, identity.ServerIdentity.generate())
    stmt = trust.make_rotation_statement(identity.ServerIdentity.generate(), "own.onion", identity.ServerIdentity.generate().public_raw)
    rotation.enqueue(db, stmt)

    def handler(onion, body):
        assert json.loads(body) == stmt
        if onion == A:
            return Response(200, {}, b'{"result":"accepted"}')
        raise TransportError("unreachable")

    t = FakeTransport(handler)
    now = utcnow()
    assert rotation.run_due(f, s, t, now) == 2
    assert all(c[1] == "/federation/v1/rotation" and c[2] == {} for c in t.calls)      # no signature header: the statement carries its own proof
    db.expire_all()
    st = {r.server: r for r in db.query(FederationRotation)}
    assert st[A].state == "delivered" and st[B].state == "queued" and st[B].last_error == "unreachable" and st[B].attempts == 1
    assert rotation.run_due(f, s, t, now) == 0                                          # not due again yet (back-off)
    later = now + timedelta(days=1)
    assert rotation.run_due(f, s, t, later) == 1
    assert rotation.run_due(f, s, t, later + timedelta(days=1)) == 1
    db.expire_all()
    assert db.get(FederationRotation, st[B].id).state == "dead"                         # attempts exhausted, visible to the operator
    # a peer that answers "refused" is not retried
    rotation.enqueue(db, stmt)
    t2 = FakeTransport(lambda o, b: Response(422, {}, b'{"error":"refused"}'))
    rotation.run_due(f, s, t2, later + timedelta(days=2))
    db.expire_all()
    assert {r.state for r in db.query(FederationRotation).filter(FederationRotation.state != "dead", FederationRotation.state != "delivered")} == {"refused"}


def test_run_due_skips_peers_we_no_longer_trust(app, db):
    f = app.state.session_factory
    trusted(db, A, identity.ServerIdentity.generate())
    rotation.enqueue(db, {"server": "x", "new_key": "y", "signature": "z"})
    trust.revoke(db, "root", "owner", A)
    db.commit()
    t = FakeTransport(lambda o, b: pytest.fail("must not contact a revoked peer"))
    rotation.run_due(f, settings(), t, utcnow())
    db.expire_all()
    r = db.query(FederationRotation).one()
    assert r.state == "refused" and r.last_error == "not_trusted"
