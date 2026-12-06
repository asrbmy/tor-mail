"""Federated delivery between real server processes over a fake Tor."""
import json
import time

import pytest
from sqlalchemy import select

from app.federation import outbox  # noqa: F401
from app.models import FederationJob, Message, MessageRecipient, User
from app.services import mailbox
from tests.federation_harness import FakeTor, Instance

ARMOR = "-----BEGIN PGP MESSAGE-----\n\nSECRETCIPHERTEXT\n-----END PGP MESSAGE-----"


@pytest.fixture
def net(tmp_path):
    tor = FakeTor()
    a, b = Instance("alpha", tmp_path, tor), Instance("beta", tmp_path, tor)
    a.trust(b)
    b.trust(a)
    a.add_user("alice")
    b.add_user("bobby")
    a.start()
    b.start()
    yield tor, a, b
    a.stop()
    b.stop()
    tor.stop()


def send_from(inst, sender, recipients, text=ARMOR):
    from app.config import Settings
    with inst.session() as db:
        user = db.scalar(select(User).where(User.username == sender))
        return mailbox.send(db, Settings(_env_file=None, **{k[8:].lower(): v for k, v in inst.env.items() if k.startswith("TORMAIL_") and k[8:].lower() in Settings.model_fields and k != "TORMAIL_ENV"} | {"env": "development"}), user, recipients, text)


def wait_for(fn, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.2)
    raise AssertionError("timed out")


def job_of(inst):
    with inst.session() as db:
        return db.scalars(select(FederationJob)).all()


def test_message_travels_between_two_servers_as_ciphertext(net):
    tor, a, b = net
    sent = send_from(a, "alice", [f"bobby@{b.onion}"])
    assert list(sent) == [] and sent.queued == [f"bobby@{b.onion}"]      # queued, not "delivered", until the peer confirms
    wait_for(lambda: any(j.status == "delivered" for j in job_of(a)))
    with b.session() as db:
        msg = db.scalar(select(Message))
        assert msg.remote_sender == f"alice@{a.onion}" and msg.sender_id is None
        assert msg.ciphertext.decode() == ARMOR                       # the same opaque bytes, nothing added or removed
        assert db.scalars(select(MessageRecipient)).all()
    assert json.loads(job_of(a)[0].results) == {"bobby": "accepted"}
    assert set(tor.requested) == {b.onion}                            # only the peer's onion name was ever requested


def test_unknown_and_keyless_recipients_are_reported_not_lost(net):
    tor, a, b = net
    b.add_user("nokey", with_key=False)
    send_from(a, "alice", [f"bobby@{b.onion}", f"ghost@{b.onion}", f"nokey@{b.onion}"])
    wait_for(lambda: any(j.status == "delivered" for j in job_of(a)))
    assert json.loads(job_of(a)[0].results) == {"bobby": "accepted", "ghost": "unknown", "nokey": "no_key"}
    with b.session() as db:
        assert db.query(MessageRecipient).count() == 1


def test_offline_peer_is_retried_with_backoff_and_nothing_is_lost(net):
    tor, a, b = net
    b.stop()
    send_from(a, "alice", [f"bobby@{b.onion}"])
    j = wait_for(lambda: next((j for j in job_of(a) if j.attempts >= 2), None))
    assert j.status in ("queued", "sending") and j.last_error in ("unreachable", "timeout")      # never "delivered" while offline
    b.start()
    wait_for(lambda: any(j.status == "delivered" for j in job_of(a)), timeout=30)
    with b.session() as db:
        assert db.query(Message).count() == 1                          # delivered exactly once after the outage


def test_one_dead_peer_does_not_block_another(net, tmp_path):
    tor, a, b = net
    c = Instance("gamma", tmp_path, tor)
    a.trust(c)
    c.trust(a)
    c.add_user("carol")                                               # gamma is never started
    send_from(a, "alice", [f"carol@{c.onion}"])
    send_from(a, "alice", [f"bobby@{b.onion}"])
    wait_for(lambda: any(j.server == b.onion and j.status == "delivered" for j in job_of(a)))
    assert any(j.server == c.onion and j.status != "delivered" for j in job_of(a))


def test_untrusted_server_cannot_deliver_and_unconfigured_recipient_is_refused(net, tmp_path):
    tor, a, b = net
    c = Instance("delta", tmp_path, tor)                              # not trusted by anyone
    c.start()
    with pytest.raises(mailbox.InvalidMessage):
        send_from(a, "alice", [f"bobby@{c.onion}"])                   # a has not approved delta
    c.trust(a)                                                         # delta trusts alpha, but alpha does not trust delta
    from app.federation import outbox as ob  # noqa: F401
    import httpx
    from app.federation import signing
    body = json.dumps({"v": 1, "message_id": "11111111-1111-1111-1111-111111111111", "sender": "mallory", "recipients": ["alice"], "ciphertext": ARMOR}).encode()
    h = signing.sign_request(c.identity, c.onion, a.onion, "POST", "/federation/v1/deliver", body)
    r = httpx.post(f"http://127.0.0.1:{a.port}/federation/v1/deliver", content=body, headers=h)
    assert r.status_code == 401 and r.json() == {"error": "unauthorized"}
    c.stop()
    with a.session() as db:
        assert db.query(Message).count() == 0


def test_replay_duplicate_and_tampering_are_rejected(net):
    import httpx
    from app.federation import signing
    tor, a, b = net
    body = json.dumps({"v": 1, "message_id": "22222222-2222-2222-2222-222222222222", "sender": "alice", "recipients": ["bobby"], "ciphertext": ARMOR}).encode()
    url = f"http://127.0.0.1:{b.port}/federation/v1/deliver"
    h = signing.sign_request(a.identity, a.onion, b.onion, "POST", "/federation/v1/deliver", body)
    r1 = httpx.post(url, content=body, headers=h)
    assert r1.status_code == 200 and r1.json() == {"results": {"bobby": "accepted"}}
    assert signing.verify_response(dict(r1.headers), b.onion, a.onion, h[signing.H_ID], 200, r1.content, b.identity.public_raw)
    assert httpx.post(url, content=body, headers=h).status_code == 409                       # same request id: replay
    h2 = signing.sign_request(a.identity, a.onion, b.onion, "POST", "/federation/v1/deliver", body)
    r2 = httpx.post(url, content=body, headers=h2)                                           # new request, same message id: idempotent
    assert r2.status_code == 200 and r2.json() == r1.json()
    h3 = signing.sign_request(a.identity, a.onion, b.onion, "POST", "/federation/v1/deliver", body)
    assert httpx.post(url, content=body + b" ", headers=h3).status_code == 401                # body changed after signing
    with b.session() as db:
        assert db.query(Message).count() == 1


def test_malformed_and_oversized_requests(net):
    import httpx
    from app.federation import signing
    tor, a, b = net
    url = f"http://127.0.0.1:{b.port}/federation/v1/deliver"

    def post(body):
        return httpx.post(url, content=body, headers=signing.sign_request(a.identity, a.onion, b.onion, "POST", "/federation/v1/deliver", body))
    assert post(b"not json").status_code == 422
    assert post(json.dumps({"v": 1, "message_id": "x", "sender": "alice", "recipients": ["bobby"], "ciphertext": ARMOR}).encode()).status_code == 422
    assert post(json.dumps({"v": 1, "message_id": "33333333-3333-3333-3333-333333333333", "sender": "alice", "recipients": ["bobby"], "ciphertext": "plain text"}).encode()).status_code == 422
    assert post(json.dumps({"v": 1, "message_id": "44444444-4444-4444-4444-444444444444", "sender": "alice", "recipients": ["bobby"], "ciphertext": ARMOR, "extra": 1}).encode()).status_code == 422
    assert httpx.post(url, content=b"x" * 600_000, headers={"Content-Type": "application/json"}).status_code in (400, 413)
    assert httpx.post(url, content=b"{}").status_code == 400                                  # unsigned
    with b.session() as db:
        assert db.query(Message).count() == 0


def test_remote_key_discovery_for_the_browser(net):
    tor, a, b = net
    c = a.login("alice")
    r = c.get(f"/api/users/bobby@{b.onion}/key")
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["username"] == f"bobby@{b.onion}" and j["remote"] is True and j["server"] == b.onion
    assert j["server_fingerprint"] == b.identity.fingerprint and "BEGIN PGP PUBLIC KEY BLOCK" in j["public_key"]
    assert set(tor.requested) == {b.onion}
    assert c.get(f"/api/users/ghost@{b.onion}/key").status_code == 404            # unknown on the remote server
    assert c.get("/api/users/alice/key").status_code == 200                        # a local lookup still works
    assert c.get(f"/api/users/alice@{a.onion}/key").json()["username"] == "alice"  # our own onion = local
    for bad in ("bobby@example.com", "bobby@localhost", f"bobby@{b.onion}:80", f"bobby@x.{b.onion}", "a@b@c"):
        assert c.get(f"/api/users/{bad}/key").status_code == 404
    assert set(tor.requested) == {b.onion}                                         # none of the bad addresses reached the network


def test_key_discovery_needs_a_trusted_server_and_a_session(net, tmp_path):
    import httpx
    from app.federation import signing
    tor, a, b = net
    other = Instance("epsilon", tmp_path, tor)
    c = a.login("alice")
    assert c.get(f"/api/users/bobby@{other.onion}/key").status_code == 409         # not connected: no network attempt
    assert other.onion not in tor.requested
    assert httpx.get(f"http://127.0.0.1:{a.port}/api/users/bobby@{b.onion}/key").status_code in (401, 403)
    # a server that is not trusted cannot read our keys
    other.start()
    h = signing.sign_request(other.identity, other.onion, a.onion, "GET", "/federation/v1/users/alice/key", b"")
    assert httpx.get(f"http://127.0.0.1:{a.port}/federation/v1/users/alice/key", headers=h).status_code == 401
    other.stop()


def test_remote_key_lookup_when_the_peer_is_offline(net):
    tor, a, b = net
    c = a.login("alice")
    b.stop()
    assert c.get(f"/api/users/bobby@{b.onion}/key").status_code == 502


CHAT_ARMOR = "-----BEGIN PGP MESSAGE-----\n\nCHATCIPHERTEXT\n-----END PGP MESSAGE-----"


def chat_send(client, chat, text=CHAT_ARMOR, cid=None):
    import uuid
    r = client.post(f"/api/chats/{chat['id']}/messages", json={"ciphertext": text, "members_version": chat["members_version"],
                                                              "client_id": cid or str(uuid.uuid4())})
    assert r.status_code == 201, r.text
    return r.json()


def test_chat_one_to_one_across_servers_and_reply(net):
    tor, a, b = net
    ca, cb = a.login("alice"), b.login("bobby")
    chat = ca.post("/api/chats", json={"kind": "direct", "username": f"bobby@{b.onion}"}).json()
    assert [m["username"] for m in chat["members"]] == ["alice", f"bobby@{b.onion}"] and chat["members"][1]["remote"] is True
    chat_send(ca, chat)
    # it arrives on the other server as a conversation with alice@alpha, from a remote sender
    items = wait_for(lambda: cb.get("/api/chats").json()["items"])
    other = items[0]
    assert [m["username"] for m in other["members"]] == ["bobby", f"alice@{a.onion}"]
    msgs = cb.get(f"/api/chats/{other['id']}/messages").json()["items"]
    assert len(msgs) == 1 and msgs[0]["sender"] == f"alice@{a.onion}" and msgs[0]["ciphertext"] == CHAT_ARMOR
    assert other["unread"] == 1 and other["last_message"]["sender"] == f"alice@{a.onion}"
    # the reply goes back to the same conversation on alpha
    chat_send(cb, other, CHAT_ARMOR.replace("CHATCIPHERTEXT", "REPLYCIPHER"))
    wait_for(lambda: len(ca.get(f"/api/chats/{chat['id']}/messages").json()["items"]) == 2)
    mine = ca.get(f"/api/chats/{chat['id']}/messages").json()["items"]
    assert [m["sender"] for m in mine] == ["alice", f"bobby@{b.onion}"]
    assert len(ca.get("/api/chats").json()["items"]) == 1                      # one conversation, not two
    assert all(j.status == "delivered" for j in job_of(a))


def test_chat_retries_are_delivered_once_and_offline_peer_catches_up(net):
    import uuid
    tor, a, b = net
    ca, cb = a.login("alice"), b.login("bobby")
    chat = ca.post("/api/chats", json={"kind": "direct", "username": f"bobby@{b.onion}"}).json()
    b.stop()
    cid = str(uuid.uuid4())
    chat_send(ca, chat, cid=cid)
    chat_send(ca, chat, cid=cid)                                                 # a client retry: stored once locally
    wait_for(lambda: any(j.attempts >= 2 for j in job_of(a)))
    assert not any(j.status == "delivered" for j in job_of(a))
    b.start()
    cb = b.login("bobby")
    wait_for(lambda: cb.get("/api/chats").json()["items"], timeout=30)
    other = cb.get("/api/chats").json()["items"][0]
    assert len(cb.get(f"/api/chats/{other['id']}/messages").json()["items"]) == 1


def test_chat_cannot_target_untrusted_or_unknown_and_never_forges_local_sender(net, tmp_path):
    import httpx
    from app.federation import signing
    tor, a, b = net
    ca = a.login("alice")
    stranger = Instance("zeta", tmp_path, tor)
    assert ca.post("/api/chats", json={"kind": "direct", "username": f"bobby@{stranger.onion}"}).status_code == 422
    assert ca.post("/api/chats", json={"kind": "direct", "username": "bobby@example.com"}).status_code == 422
    # a trusted server naming a *local-looking* sender can only ever appear as name@its-own-onion
    body = json.dumps({"v": 1, "message_id": "55555555-5555-5555-5555-555555555555", "sender": "alice", "recipient": "bobby", "ciphertext": CHAT_ARMOR, "ttl": None}).encode()
    h = signing.sign_request(a.identity, a.onion, b.onion, "POST", "/federation/v1/chat", body)
    r = httpx.post(f"http://127.0.0.1:{b.port}/federation/v1/chat", content=body, headers=h)
    assert r.status_code == 200 and r.json() == {"results": {"bobby": "accepted"}}
    cb = b.login("bobby")
    item = cb.get("/api/chats").json()["items"][0]
    assert item["last_message"]["sender"] == f"alice@{a.onion}"                    # never plain "alice"
    h2 = signing.sign_request(a.identity, a.onion, b.onion, "POST", "/federation/v1/chat", body)
    r2 = httpx.post(f"http://127.0.0.1:{b.port}/federation/v1/chat", content=body, headers=h2)
    assert r2.json() == r.json() and len(cb.get(f"/api/chats/{item['id']}/messages").json()["items"]) == 1     # duplicate id: stored once


def test_chat_attachment_travels_as_ciphertext_and_downloads_on_the_other_side(net):
    import uuid
    tor, a, b = net
    ca, cb = a.login("alice"), b.login("bobby")
    chat = ca.post("/api/chats", json={"kind": "direct", "username": f"bobby@{b.onion}"}).json()
    blob = b"\x85\x02\x0cOPAQUE-ATTACHMENT-BYTES" + bytes(range(200))
    up = ca.post(f"/api/chats/{chat['id']}/blobs", content=blob, headers={"Content-Type": "application/octet-stream"})
    assert up.status_code == 201, up.text
    bid = up.json()["id"]
    r = ca.post(f"/api/chats/{chat['id']}/messages", json={"ciphertext": CHAT_ARMOR, "members_version": chat["members_version"],
                                                          "client_id": str(uuid.uuid4()), "blob_ids": [bid]})
    assert r.status_code == 201, r.text
    other = wait_for(lambda: cb.get("/api/chats").json()["items"])[0]
    msgs = cb.get(f"/api/chats/{other['id']}/messages").json()["items"]
    assert msgs[0]["blobs"] == [bid]                                           # the signed message refers to it by the sender's id
    got = cb.get(f"/api/chats/{other['id']}/blobs/{bid}")
    assert got.status_code == 200 and got.content == blob
    with b.session() as db:
        from app.models import FederationBlobIn
        assert db.query(FederationBlobIn).count() == 0                        # staging row was claimed
    assert all(j.status == "delivered" for j in job_of(a))


def test_attachment_limits_and_bad_uploads_to_the_blob_endpoint(net):
    import httpx
    from app.federation import signing
    tor, a, b = net
    ca = a.login("alice")
    chat = ca.post("/api/chats", json={"kind": "direct", "username": f"bobby@{b.onion}"}).json()
    ids = []
    for _ in range(4):
        ids.append(ca.post(f"/api/chats/{chat['id']}/blobs", content=b"\x85" + b"x" * 50, headers={"Content-Type": "application/octet-stream"}).json()["id"])
    r = ca.post(f"/api/chats/{chat['id']}/messages", json={"ciphertext": CHAT_ARMOR, "members_version": chat["members_version"], "blob_ids": ids})
    assert r.status_code == 422                                                # more than 3 attachments to another server
    bid = "66666666-6666-6666-6666-666666666666"
    path = f"/federation/v1/blobs/{bid}"

    def put(data, p=path, signer=a):
        h = signing.sign_request(signer.identity, signer.onion, b.onion, "POST", p, data)
        return httpx.post(f"http://127.0.0.1:{b.port}{p}", content=data, headers=h)
    assert put(b"\x00plain").status_code == 422                                # not OpenPGP framing
    assert put(b"").status_code == 422
    assert put(b"\x85" + b"x" * (3 * 1024 * 1024)).status_code == 413          # over the size limit
    assert put(b"\x85abc", "/federation/v1/blobs/not-a-uuid").status_code == 422
    assert httpx.post(f"http://127.0.0.1:{b.port}{path}", content=b"\x85abc").status_code == 400        # unsigned
    assert put(b"\x85abc").status_code == 200
    # a message that names an attachment the peer never sent is refused for retry, not accepted
    body = json.dumps({"v": 1, "message_id": "77777777-7777-7777-7777-777777777777", "sender": "alice", "recipient": "bobby", "ciphertext": CHAT_ARMOR,
                       "ttl": None, "blobs": ["88888888-8888-8888-8888-888888888888"]}).encode()
    h = signing.sign_request(a.identity, a.onion, b.onion, "POST", "/federation/v1/chat", body)
    r = httpx.post(f"http://127.0.0.1:{b.port}/federation/v1/chat", content=body, headers=h)
    assert r.status_code == 409 and r.json() == {"error": "missing_blob"}


def sent_remote(client, mid=None):
    items = client.get("/api/mailbox/sent").json()["items"]
    return items[0]["remote"] if mid is None else next(i for i in items if i["id"] == mid)["remote"]


def test_sender_sees_per_recipient_delivery_state_for_mail(net):
    tor, a, b = net
    ca = a.login("alice")
    b.stop()
    send_from(a, "alice", [f"bobby@{b.onion}"])
    wait_for(lambda: any(j.attempts >= 1 for j in job_of(a)))
    assert sent_remote(ca) == [{"address": f"bobby@{b.onion}", "state": "retrying"}]          # unreachable: not "delivered"
    b.start()
    wait_for(lambda: any(j.status == "delivered" for j in job_of(a)), timeout=30)
    assert sent_remote(ca) == [{"address": f"bobby@{b.onion}", "state": "delivered"}]
    send_from(a, "alice", [f"bobby@{b.onion}", f"ghost@{b.onion}"])
    wait_for(lambda: sum(j.status == "delivered" for j in job_of(a)) == 2)
    states = {r["address"]: r["state"] for r in sent_remote(ca)}
    assert states == {f"bobby@{b.onion}": "delivered", f"ghost@{b.onion}": "not_accepted"}
    mid = ca.get("/api/mailbox/sent").json()["items"][0]["id"]
    assert {r["state"] for r in ca.get(f"/api/mailbox/sent/{mid}").json()["remote"]} == {"delivered", "not_accepted"}
    with a.session() as db:                                                                     # a job that ran out of attempts
        j = job_of(a)[0]
        j2 = db.get(FederationJob, j.id)
        j2.status = "dead"
        db.commit()
    assert "failed" in {r["state"] for r in sent_remote(ca, mid) + ca.get("/api/mailbox/sent").json()["items"][1]["remote"]}
    # the recipient never sees any of this
    cb = b.login("bobby")
    inbox = cb.get("/api/mailbox/inbox").json()["items"]
    assert inbox and "remote" not in inbox[0]


def test_sender_sees_chat_message_delivery_state(net):
    tor, a, b = net
    ca = a.login("alice")
    chat = ca.post("/api/chats", json={"kind": "direct", "username": f"bobby@{b.onion}"}).json()
    b.stop()
    chat_send(ca, chat)
    wait_for(lambda: any(j.attempts >= 1 for j in job_of(a)))
    st = ca.get(f"/api/chats/{chat['id']}/delivery").json()["states"]
    assert list(st.values()) == ["retrying"]
    assert ca.get(f"/api/chats/{chat['id']}/messages").json()["items"][0]["delivery"] == "retrying"
    b.start()
    wait_for(lambda: all(j.status == "delivered" for j in job_of(a)), timeout=30)
    assert list(ca.get(f"/api/chats/{chat['id']}/delivery").json()["states"].values()) == ["delivered"]
    # an ordinary local chat has no delivery state
    a.add_user("carol")
    c2 = ca.post("/api/chats", json={"kind": "direct", "username": "carol"}).json()
    assert ca.get(f"/api/chats/{c2['id']}/delivery").json() == {"states": {}}


def test_rotated_server_key_reaches_the_peer_automatically_and_delivery_resumes(net, tmp_path):
    import os
    import subprocess
    import sys

    from app.federation import identity
    from app.models import RemoteServer
    tor, a, b = net
    a.stop()
    stmt_file = tmp_path / "statement.json"
    env = {**os.environ, **a.env}
    r = subprocess.run([sys.executable, "-m", "scripts.federation", "rotate", str(stmt_file)], env=env, cwd=str(__import__("tests.federation_harness", fromlist=["ROOT"]).ROOT),
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    new_key = json.loads(stmt_file.read_text())["new_key"]
    with b.session() as db:
        assert db.scalar(select(RemoteServer.public_key).where(RemoteServer.onion == a.onion)) != new_key      # nothing told them yet
    a.start()                                                                                                    # the worker now delivers the statement
    wait_for(lambda: _pinned(b, a.onion) == new_key, timeout=40)
    # mail from the rotated server (signed with the new key) is now accepted by the peer
    send_from(a, "alice", [f"bobby@{b.onion}"])
    wait_for(lambda: any(j.status == "delivered" for j in job_of(a)), timeout=40)
    with b.session() as db:
        assert db.query(Message).count() == 1
    from app.models import FederationRotation
    with a.session() as db:
        assert [x.state for x in db.scalars(select(FederationRotation))] == ["delivered"]
    assert identity.public_b64(identity.ServerIdentity.load(a.key_path).public_raw) == new_key


def _pinned(inst, onion):
    from app.models import RemoteServer
    with inst.session() as db:
        return db.scalar(select(RemoteServer.public_key).where(RemoteServer.onion == onion))
