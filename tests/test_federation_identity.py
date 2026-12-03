"""Federation identity: onion addresses, signed requests, key pinning, rotation, replay."""
import base64
import hashlib
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from app.federation import identity, signing, trust
from app.federation.address import AddressError, parse, resolve
from app.models import RemoteServer
from app.models.base import utcnow
from app.services import audit


def onion_for(pub: bytes) -> str:
    ver = b"\x03"
    chk = hashlib.sha3_256(b".onion checksum" + pub + ver).digest()[:2]
    return base64.b32encode(pub + chk + ver).decode().lower() + ".onion"


A, B = onion_for(b"\x01" * 32), onion_for(b"\x02" * 32)


def test_valid_and_invalid_onion_addresses():
    assert parse(f"Bob@{A.upper()}").server == A and str(parse(f"bob@{A}")) == f"bob@{A}"
    assert parse("bob").is_local
    bad_checksum = A[:-7] + ("a" if A[-7] != "a" else "b") + ".onion"
    for bad in [f"bob@{bad_checksum}", "bob@example.com", "bob@localhost", "bob@127.0.0.1", f"bob@x.{A}", f"bob@{A}:8000",
                f"bob@{A}/path", "bob@abc.onion", "bob@" + "a" * 56 + ".onion", f"bob@evil@{A}", "@" + A, f"bob @{A}",
                f"bob@{A}\n", f"bob@{A[:-6]}а.onion", "b@" + A]:
        with pytest.raises(AddressError):
            parse(bad)


def test_own_server_part_resolves_to_local():
    assert resolve(f"bob@{A}", A).is_local and not resolve(f"bob@{B}", A).is_local


def test_key_file_is_private_and_not_overwritten(tmp_path):
    p = tmp_path / "k.pem"
    ident = identity.ServerIdentity.generate()
    ident.save(p)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert identity.ServerIdentity.load(p).fingerprint == ident.fingerprint
    with pytest.raises(FileExistsError):
        identity.ServerIdentity.generate().save(p)
    os.chmod(p, 0o644)
    with pytest.raises(PermissionError):
        identity.ServerIdentity.load(p)


def _pair(db):
    """Server B trusts server A. Returns (A's identity, lookup function B uses)."""
    a = identity.ServerIdentity.generate()
    trust.add_server(db, "root", "owner", A, identity.public_b64(a.public_raw), own_onion=B)
    trust.approve(db, "root", "owner", A, a.fingerprint)
    return a, lambda onion: trust.pinned_key_for(db, onion)


def test_signed_request_verifies_and_binds_every_field(db):
    a, lookup = _pair(db)
    body = b'{"x":1}'
    h = signing.sign_request(a, A, B, "POST", "/federation/v1/deliver", body)
    v = signing.verify_request(h, "POST", "/federation/v1/deliver", body, B, lookup)
    assert v.sender == A
    for kw in (dict(method="GET"), dict(path="/federation/v1/other"), dict(body=b'{"x":2}'), dict(own=onion_for(b"\x03" * 32))):
        with pytest.raises(signing.SignatureError) as e:
            signing.verify_request(h, kw.get("method", "POST"), kw.get("path", "/federation/v1/deliver"), kw.get("body", body),
                                   kw.get("own", B), lookup)
        assert e.value.code == "unauthorized"


def test_stale_future_malformed_and_unknown_sender(db):
    a, lookup = _pair(db)
    now = datetime.now(timezone.utc)
    old = signing.sign_request(a, A, B, "POST", "/p", b"", now - timedelta(seconds=400))
    with pytest.raises(signing.SignatureError, match="stale"):
        signing.verify_request(old, "POST", "/p", b"", B, lookup)
    fut = signing.sign_request(a, A, B, "POST", "/p", b"", now + timedelta(seconds=400))
    with pytest.raises(signing.SignatureError, match="stale"):
        signing.verify_request(fut, "POST", "/p", b"", B, lookup)
    h = signing.sign_request(a, A, B, "POST", "/p", b"")
    for mutate in ({signing.H_ID: "short"}, {signing.H_SERVER: "not-an-onion"}, {signing.H_TIME: "abc"}, {signing.H_SIG: ""}):
        with pytest.raises(signing.SignatureError, match="malformed"):
            signing.verify_request({**h, **mutate}, "POST", "/p", b"", B, lookup)
    stranger = identity.ServerIdentity.generate()
    c = onion_for(b"\x07" * 32)
    hs = signing.sign_request(stranger, c, B, "POST", "/p", b"")
    with pytest.raises(signing.SignatureError, match="unauthorized"):
        signing.verify_request(hs, "POST", "/p", b"", B, lookup)
    # the right server name signed with someone else's key is also refused
    forged = signing.sign_request(stranger, A, B, "POST", "/p", b"")
    with pytest.raises(signing.SignatureError, match="unauthorized"):
        signing.verify_request(forged, "POST", "/p", b"", B, lookup)


def test_pending_blocked_and_revoked_servers_are_refused_like_unknown(db):
    a = identity.ServerIdentity.generate()
    trust.add_server(db, "root", "owner", A, identity.public_b64(a.public_raw))
    lookup = lambda o: trust.pinned_key_for(db, o)  # noqa: E731
    h = signing.sign_request(a, A, B, "POST", "/p", b"")
    with pytest.raises(signing.SignatureError, match="unauthorized"):          # pending
        signing.verify_request(h, "POST", "/p", b"", B, lookup)
    trust.approve(db, "root", "owner", A, a.fingerprint)
    signing.verify_request(h, "POST", "/p", b"", B, lookup)
    trust.revoke(db, "root", "owner", A)
    with pytest.raises(signing.SignatureError, match="unauthorized"):
        signing.verify_request(h, "POST", "/p", b"", B, lookup)
    with pytest.raises(trust.TrustError):                                      # revoked can't be re-approved in place
        trust.approve(db, "root", "owner", A, a.fingerprint)
    trust.block(db, "root", "owner", A)
    with pytest.raises(trust.TrustError):
        trust.approve(db, "root", "owner", A, a.fingerprint)


def test_approval_needs_the_verified_fingerprint_and_is_audited(db):
    a = identity.ServerIdentity.generate()
    trust.add_server(db, "root", "owner", A, identity.public_b64(a.public_raw))
    with pytest.raises(trust.TrustError):
        trust.approve(db, "root", "owner", A, identity.ServerIdentity.generate().fingerprint)
    assert db.query(RemoteServer).one().status == "pending"
    trust.approve(db, "root", "owner", A, a.fingerprint.upper().replace(" ", ""))     # case/spacing do not matter
    assert db.query(RemoteServer).one().status == "trusted"
    assert audit.verify(db)["ok"]
    with pytest.raises(trust.TrustError):
        trust.add_server(db, "root", "owner", A, identity.public_b64(a.public_raw))   # duplicate
    with pytest.raises(trust.TrustError):
        trust.add_server(db, "root", "owner", B, identity.public_b64(a.public_raw), own_onion=B)   # ourselves


def test_key_rotation_needs_a_statement_from_the_pinned_key(db):
    old, lookup = _pair(db)
    new = identity.ServerIdentity.generate()
    mallory = identity.ServerIdentity.generate()
    with pytest.raises(trust.TrustError):                                       # signed by the wrong key
        trust.accept_rotation(db, A, trust.make_rotation_statement(mallory, A, new.public_raw))
    assert lookup(A) == old.public_raw
    stmt = trust.make_rotation_statement(old, A, new.public_raw)
    with pytest.raises(trust.TrustError):                                       # statement for another server name
        trust.accept_rotation(db, A, {**stmt, "server": B})
    trust.accept_rotation(db, A, stmt)
    assert lookup(A) == new.public_raw
    h_old = signing.sign_request(old, A, B, "POST", "/p", b"")
    with pytest.raises(signing.SignatureError):                                 # the old key stops working
        signing.verify_request(h_old, "POST", "/p", b"", B, lookup)
    signing.verify_request(signing.sign_request(new, A, B, "POST", "/p", b""), "POST", "/p", b"", B, lookup)
    assert audit.verify(db)["ok"]


def test_replay_protection_and_purge(db):
    t0 = utcnow()
    assert trust.remember_request(db, A, "r" * 22, t0)
    assert not trust.remember_request(db, A, "r" * 22, t0)
    assert trust.remember_request(db, B, "r" * 22, t0)          # same id from another sender is a different request
    assert trust.purge_nonces(db, 900, t0 + timedelta(seconds=901)) == 2
    assert trust.remember_request(db, A, "r" * 22, t0 + timedelta(seconds=902))


def test_rotation_cli_round_trip(tmp_path, monkeypatch):
    """Server A rotates with the CLI; server B (a database) applies the statement; the new key works and the old one stops."""
    import json
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    key = tmp_path / "k.pem"
    env = {**os.environ, "TORMAIL_FEDERATION_KEY_PATH": str(key), "TORMAIL_FEDERATION_ONION": A, "TORMAIL_ENV": "development",
           "TORMAIL_DATABASE_URL": f"sqlite:///{tmp_path}/x.db"}

    def run(*args):
        return subprocess.run([sys.executable, "-m", "scripts.federation", *args], cwd=root, env=env, capture_output=True, text=True)
    assert run("init").returncode == 0 and run("init").returncode == 1               # second init refuses to overwrite
    old = identity.ServerIdentity.load(key)
    r = run("rotate", str(tmp_path / "stmt.json"))
    assert r.returncode == 0, r.stderr
    new = identity.ServerIdentity.load(key)
    assert new.fingerprint != old.fingerprint and len(list(tmp_path.glob("k.pem.old-*"))) == 1       # old key kept
    stmt = json.loads((tmp_path / "stmt.json").read_text())
    assert stmt["server"] == A and stmt["new_key"] == identity.public_b64(new.public_raw)
    assert run("rotate", str(tmp_path / "stmt.json")).returncode == 1                  # will not overwrite the statement
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.models.base import Base
    eng = create_engine(f"sqlite:///{tmp_path}/peer.db")
    Base.metadata.create_all(eng)
    with sessionmaker(eng)() as db:
        trust.add_server(db, "root", "owner", A, identity.public_b64(old.public_raw), own_onion=B)
        trust.approve(db, "root", "owner", A, old.fingerprint)
        db.commit()
        assert trust.pinned_key_for(db, A) == old.public_raw
    env["TORMAIL_DATABASE_URL"] = f"sqlite:///{tmp_path}/peer.db"
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**stmt, "signature": stmt["signature"][::-1]}))
    assert run("accept", A, str(bad)).returncode == 1                                   # a forged statement is refused
    assert run("accept", A, str(tmp_path / "stmt.json")).returncode == 0
    with sessionmaker(eng)() as db:
        assert trust.pinned_key_for(db, A) == new.public_raw
