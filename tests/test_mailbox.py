import uuid
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.models import Message, MessageRecipient, utcnow
from app.services import mailbox as svc
from tests.conftest import csrf, new_client, register, upload_key


def armor(tag="x"):
    return f"-----BEGIN PGP MESSAGE-----\n\n{tag}\n-----END PGP MESSAGE-----"


@pytest.fixture
def trio(app):
    """alice, bob, mallory: three independent logged-in clients with their CSRF headers."""
    out = {}
    for name in ("alice", "bobby", "mallory"):
        c = new_client(app)
        h = csrf(register(c, name))
        assert upload_key(c, h, tag=name).status_code == 200
        out[name] = (c, h)
    return out


def send(who, to, tag="x", code=201):
    c, h = who
    r = c.post("/api/messages", headers=h, json={"recipients": to if isinstance(to, list) else [to], "ciphertext": armor(tag)})
    assert r.status_code == code, r.text
    return r


def inbox(who, **params):
    return who[0].get("/api/mailbox/inbox", params=params).json()


def test_send_and_receive(trio):
    r = send(trio["alice"], "Bobby", "hello")
    assert r.json() == {"status": "delivered", "delivered_to": ["bobby"]}
    box = inbox(trio["bobby"])
    assert box["unread"] == 1 and len(box["items"]) == 1
    item = box["items"][0]
    assert item["sender"] == "alice" and item["is_read"] is False and "hello" in item["ciphertext"]
    assert inbox(trio["mallory"])["items"] == []
    sent = trio["alice"][0].get("/api/mailbox/sent").json()["items"]
    assert sent[0]["recipients"] == ["bobby"]
    assert "is_read" not in sent[0]          # no read receipts leak to the sender


def test_server_stores_only_what_it_was_given(trio, db):
    send(trio["alice"], "bobby", "opaque-blob")
    m = db.scalar(select(Message))
    assert m.ciphertext == armor("opaque-blob").encode() and m.size_bytes == len(m.ciphertext)


def test_multi_recipient_and_dedupe_and_self_send(trio):
    r = send(trio["alice"], ["bobby", "BOBBY", "mallory", "alice"])
    assert r.json()["delivered_to"] == ["bobby", "mallory", "alice"]
    assert len(inbox(trio["alice"])["items"]) == 1                      # self-send lands in own inbox
    assert len(trio["alice"][0].get("/api/mailbox/sent").json()["items"]) == 1


@pytest.mark.parametrize("payload", [
    {"recipients": ["bobby"], "ciphertext": "just plaintext"},
    {"recipients": ["bobby"], "ciphertext": "-----BEGIN PGP MESSAGE-----\nno end marker"},
    {"recipients": [], "ciphertext": "x"},
    {"recipients": ["bobby"], "ciphertext": armor("x"), "sender": "mallory"},   # unknown field
])
def test_send_validation(trio, payload):
    c, h = trio["alice"]
    assert c.post("/api/messages", headers=h, json=payload).status_code == 422
    assert inbox(trio["bobby"])["items"] == []


def test_unknown_recipient_is_all_or_nothing(trio):
    r = send(trio["alice"], ["bobby", "nosuchuser"], code=404)
    assert "nosuchuser" in r.json()["detail"]
    assert inbox(trio["bobby"])["items"] == []


def test_size_and_recipient_limits(trio, app, settings):
    app.state.settings = settings.model_copy(update={"max_message_bytes": 1024, "max_recipients": 2})
    c, h = trio["alice"]
    big = armor("a" * 2000)
    assert c.post("/api/messages", headers=h, json={"recipients": ["bobby"], "ciphertext": big}).status_code == 422
    r = c.post("/api/messages", headers=h, json={"recipients": ["bobby", "mallory", "alice"], "ciphertext": armor()})
    assert r.status_code == 422


def test_send_rate_limit_counts_probes(trio, app, settings):
    app.state.settings = settings.model_copy(update={"send_per_hour": 3})
    send(trio["alice"], "bobby")
    send(trio["alice"], "ghost1", code=404)       # failed probes consume budget
    send(trio["alice"], "ghost2", code=404)
    r = send(trio["alice"], "bobby", code=429)
    assert int(r.headers["retry-after"]) > 0
    assert len(inbox(trio["bobby"])["items"]) == 1


def test_send_requires_auth_and_csrf(trio, app):
    anon = new_client(app)
    body = {"recipients": ["bobby"], "ciphertext": armor()}
    assert anon.post("/api/messages", json=body).status_code == 401
    assert trio["alice"][0].post("/api/messages", json=body).status_code == 403
    assert trio["alice"][0].post("/api/messages", json=body, headers=trio["mallory"][1]).status_code == 403


# ---- authorization: one user cannot touch another's mailbox ----------------------------------------


def test_cross_user_access_is_denied_everywhere(trio):
    send(trio["alice"], "bobby", "secret")
    mid = inbox(trio["bobby"])["items"][0]["id"]
    mal, mh = trio["mallory"]
    for folder in ("inbox", "trash", "sent"):
        assert mal.get(f"/api/mailbox/{folder}/{mid}").status_code == 404
        assert mal.delete(f"/api/mailbox/{folder}/{mid}", headers=mh).status_code == 404
    assert mal.post(f"/api/mailbox/inbox/{mid}/read", headers=mh, json={"is_read": True}).status_code == 404
    assert mal.post(f"/api/mailbox/trash/{mid}/restore", headers=mh).status_code == 404
    # indistinguishable from a message that never existed
    assert mal.get(f"/api/mailbox/inbox/{uuid.uuid4()}").status_code == 404
    # victim state untouched
    assert inbox(trio["bobby"])["items"][0]["is_read"] is False and len(inbox(trio["bobby"])["items"]) == 1


def test_sender_cannot_read_via_recipient_folders_and_vice_versa(trio):
    send(trio["alice"], "bobby")
    mid = inbox(trio["bobby"])["items"][0]["id"]
    a, ah = trio["alice"]
    b, bh = trio["bobby"]
    assert a.get(f"/api/mailbox/inbox/{mid}").status_code == 404      # sender is not a recipient
    assert b.get(f"/api/mailbox/sent/{mid}").status_code == 404       # recipient is not the sender
    assert a.get(f"/api/mailbox/sent/{mid}").status_code == 200
    assert b.get(f"/api/mailbox/inbox/{mid}").status_code == 200
    assert a.post(f"/api/mailbox/inbox/{mid}/read", headers=ah, json={"is_read": True}).status_code == 404


def test_unauthenticated_mailbox_access(app, trio):
    send(trio["alice"], "bobby")
    mid = inbox(trio["bobby"])["items"][0]["id"]
    anon = new_client(app)
    for path in ("/api/mailbox/inbox", "/api/mailbox/sent", f"/api/mailbox/inbox/{mid}"):
        assert anon.get(path).status_code == 401


def test_bad_folder_and_ids(trio):
    c, h = trio["alice"]
    assert c.get("/api/mailbox/drafts").status_code == 422
    assert c.get("/api/mailbox/inbox/not-a-uuid").status_code == 422
    assert c.get("/api/mailbox/inbox", params={"cursor": "!!!"}).status_code == 400


# ---- read state, delete, restore, purge --------------------------------------------------------------


def test_read_unread_toggle(trio):
    send(trio["alice"], "bobby")
    b, bh = trio["bobby"]
    mid = inbox(trio["bobby"])["items"][0]["id"]
    assert b.post(f"/api/mailbox/inbox/{mid}/read", headers=bh, json={"is_read": True}).status_code == 204
    box = inbox(trio["bobby"])
    assert box["unread"] == 0 and box["items"][0]["is_read"] is True
    assert b.post(f"/api/mailbox/inbox/{mid}/read", headers=bh, json={"is_read": False}).status_code == 204
    assert inbox(trio["bobby"])["unread"] == 1


def test_delete_flow_inbox_trash_restore_permanent(trio, db):
    send(trio["alice"], "bobby")
    b, bh = trio["bobby"]
    mid = inbox(trio["bobby"])["items"][0]["id"]
    assert b.delete(f"/api/mailbox/inbox/{mid}", headers=bh).json() == {"result": "trashed"}
    assert inbox(trio["bobby"])["items"] == []
    assert b.get("/api/mailbox/trash").json()["items"][0]["id"] == mid
    assert b.get(f"/api/mailbox/inbox/{mid}").status_code == 404
    assert b.post(f"/api/mailbox/trash/{mid}/restore", headers=bh).status_code == 204
    assert inbox(trio["bobby"])["items"][0]["id"] == mid
    b.delete(f"/api/mailbox/inbox/{mid}", headers=bh)
    assert b.delete(f"/api/mailbox/trash/{mid}", headers=bh).json() == {"result": "deleted"}
    assert b.get("/api/mailbox/trash").json()["items"] == []
    # sender still holds it, so the ciphertext row survives
    assert db.scalar(select(Message)) is not None


def test_message_removed_when_last_holder_deletes(trio, db):
    send(trio["alice"], "bobby")
    a, ah = trio["alice"]
    b, bh = trio["bobby"]
    mid = inbox(trio["bobby"])["items"][0]["id"]
    assert a.delete(f"/api/mailbox/sent/{mid}", headers=ah).json() == {"result": "deleted"}
    assert a.get("/api/mailbox/sent").json()["items"] == []
    assert b.get(f"/api/mailbox/inbox/{mid}").status_code == 200       # recipient unaffected
    db.expire_all()
    assert db.scalar(select(Message)) is not None
    b.delete(f"/api/mailbox/inbox/{mid}", headers=bh)
    b.delete(f"/api/mailbox/trash/{mid}", headers=bh)
    db.expire_all()
    assert db.scalar(select(Message)) is None and db.scalar(select(MessageRecipient)) is None


def test_trash_purge_after_retention(trio, db, settings):
    send(trio["alice"], "bobby", "old")
    send(trio["alice"], "bobby", "recent")
    b, bh = trio["bobby"]
    ids = [i["id"] for i in inbox(trio["bobby"])["items"]]
    for mid in ids:
        b.delete(f"/api/mailbox/inbox/{mid}", headers=bh)
    old = db.scalar(select(MessageRecipient).where(MessageRecipient.message_id == uuid.UUID(ids[1])))
    old.deleted_at = utcnow() - timedelta(days=31)
    db.commit()
    assert svc.purge_trash(db, settings) == 1
    assert [i["id"] for i in b.get("/api/mailbox/trash").json()["items"]] == [ids[0]]


def test_account_deletion_keeps_recipients_copy_without_sender(trio, db):
    send(trio["alice"], "bobby")
    a, ah = trio["alice"]
    assert a.post("/api/account/delete", headers=ah, json={"password": "correct horse 7 battery"}).status_code == 204
    item = inbox(trio["bobby"])["items"][0]
    assert item["sender"] is None
    b, bh = trio["bobby"]
    b.delete(f"/api/mailbox/inbox/{item['id']}", headers=bh)
    b.delete(f"/api/mailbox/trash/{item['id']}", headers=bh)
    db.expire_all()
    assert db.scalar(select(Message)) is None          # no sender, no recipients: gone


# ---- pagination -------------------------------------------------------------------------------------


def test_keyset_pagination_is_complete_ordered_and_stable(trio):
    for n in range(7):
        send(trio["alice"], "bobby", f"m{n}")
    seen, cursor, pages = [], None, 0
    while True:
        page = inbox(trio["bobby"], limit=3, **({"cursor": cursor} if cursor else {}))
        seen += [i["ciphertext"] for i in page["items"]]
        pages += 1
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert pages == 3 and len(seen) == 7 and len(set(seen)) == 7
    assert [s.split("\n")[2] for s in seen] == [f"m{n}" for n in range(6, -1, -1)]   # newest first


def test_new_mail_during_pagination_does_not_duplicate(trio):
    for n in range(4):
        send(trio["alice"], "bobby", f"m{n}")
    first = inbox(trio["bobby"], limit=2)
    send(trio["alice"], "bobby", "late")
    second = inbox(trio["bobby"], limit=2, cursor=first["next_cursor"])
    ids = [i["id"] for i in first["items"] + second["items"]]
    assert len(ids) == len(set(ids)) == 4


def test_limit_is_capped(trio, app, settings):
    app.state.settings = settings.model_copy(update={"page_size_max": 2})
    for n in range(4):
        send(trio["alice"], "bobby", f"m{n}")
    assert len(inbox(trio["bobby"], limit=50)["items"]) == 2
    assert trio["bobby"][0].get("/api/mailbox/inbox", params={"limit": 0}).status_code == 422


def test_sent_mail_storage_quota_per_account(app, trio):
    one = len(armor("q").encode())
    app.state.settings.mail_user_sent_quota_bytes = 3 * one + 1024 - 1024
    for _ in range(2):
        send(trio["alice"], "bobby", "q")
    r = send(trio["alice"], ["bobby", "mallory"], "q", code=422)                          # 2 copies would exceed the quota
    assert "Storage limit" in r.text
    send(trio["alice"], "bobby", "q")                                                       # exactly at the limit is fine
    send(trio["alice"], "bobby", "q", code=422)
    send(trio["bobby"], "alice", "q")                                                       # another account is unaffected


# ---- star / archive / views -----------------------------------------------------------------------------


def ids(who, folder):
    return [m["id"] for m in who[0].get(f"/api/mailbox/{folder}").json()["items"]]


def flags(who, mid, **body):
    c, h = who
    return c.post(f"/api/mailbox/inbox/{mid}/flags", headers=h, json=body)


def test_star_and_archive_move_messages_between_views(trio):
    send(trio["alice"], "bobby", "one"); send(trio["alice"], "bobby", "two")
    bob = trio["bobby"]
    first, second = ids(bob, "inbox")
    assert flags(bob, first, starred=True).status_code == 204
    assert flags(bob, second, archived=True).status_code == 204
    assert ids(bob, "inbox") == [first] and ids(bob, "archive") == [second] and ids(bob, "starred") == [first]
    item = bob[0].get(f"/api/mailbox/inbox/{first}").json()
    assert item["starred"] is True and item["archived"] is False
    # an archived message can also be starred, and shows in both views
    assert flags(bob, second, starred=True).status_code == 204
    assert set(ids(bob, "starred")) == {first, second}
    assert flags(bob, second, archived=False, starred=False).status_code == 204
    assert set(ids(bob, "inbox")) == {first, second} and ids(bob, "archive") == []


def test_archived_mail_does_not_count_as_unread_and_trash_clears_archive(trio):
    send(trio["alice"], "bobby", "one")
    bob = trio["bobby"]
    mid = ids(bob, "inbox")[0]
    assert bob[0].get("/api/summary").json() == {"inbox_unread": 1}
    flags(bob, mid, archived=True)
    assert bob[0].get("/api/summary").json() == {"inbox_unread": 0}
    assert bob[0].get("/api/mailbox/archive").json()["unread"] == 0
    assert bob[0].delete(f"/api/mailbox/archive/{mid}", headers=bob[1]).json()["result"] == "trashed"
    assert ids(bob, "trash") == [mid] and ids(bob, "archive") == []
    assert bob[0].post(f"/api/mailbox/trash/{mid}/restore", headers=bob[1]).status_code == 204
    assert ids(bob, "inbox") == [mid]                                           # restored to the inbox, not the archive


def test_flags_are_private_and_need_csrf_and_valid_input(trio):
    send(trio["alice"], "bobby", "one")
    mid = ids(trio["bobby"], "inbox")[0]
    assert flags(trio["mallory"], mid, starred=True).status_code == 404         # someone else's message looks missing
    assert flags(trio["alice"], mid, starred=True).status_code == 404           # even the sender has no inbox row
    assert trio["bobby"][0].post(f"/api/mailbox/inbox/{mid}/flags", json={"starred": True}).status_code == 403
    assert flags(trio["bobby"], mid, starred="maybe").status_code == 422
    assert flags(trio["bobby"], mid, other=True).status_code == 422
    assert ids(trio["mallory"], "starred") == [] and ids(trio["alice"], "archive") == []
    assert trio["bobby"][0].get("/api/summary").status_code == 200


# ---- drafts --------------------------------------------------------------------------------------------


def test_draft_lifecycle_and_privacy_between_users(trio):
    a, m = trio["alice"], trio["mallory"]
    r = a[0].post("/api/drafts", headers=a[1], json={"ciphertext": armor("draft one")})
    assert r.status_code == 201 and "ciphertext" not in r.json()
    did = r.json()["id"]
    assert [d["id"] for d in a[0].get("/api/drafts").json()["items"]] == [did]
    assert "draft one" in a[0].get(f"/api/drafts/{did}").json()["ciphertext"]
    assert a[0].put(f"/api/drafts/{did}", headers=a[1], json={"ciphertext": armor("draft two")}).status_code == 200
    assert "draft two" in a[0].get(f"/api/drafts/{did}").json()["ciphertext"]
    # another account sees nothing and can change nothing; it looks exactly like a missing draft
    assert m[0].get("/api/drafts").json()["items"] == []
    for call in (m[0].get(f"/api/drafts/{did}"), m[0].put(f"/api/drafts/{did}", headers=m[1], json={"ciphertext": armor("x")}),
                 m[0].delete(f"/api/drafts/{did}", headers=m[1])):
        assert call.status_code == 404
    assert a[0].delete(f"/api/drafts/{did}", headers=a[1]).status_code == 204
    assert a[0].get(f"/api/drafts/{did}").status_code == 404


def test_drafts_refuse_plaintext_missing_csrf_oversize_and_unknown_ids(trio, app):
    a = trio["alice"]
    assert a[0].post("/api/drafts", headers=a[1], json={"ciphertext": "dear bob, my secret"}).status_code == 422
    assert a[0].post("/api/drafts", json={"ciphertext": armor()}).status_code == 403
    big = "-----BEGIN PGP MESSAGE-----\n\n" + "A" * (app.state.settings.max_message_bytes + 10) + "\n-----END PGP MESSAGE-----"
    assert a[0].post("/api/drafts", headers=a[1], json={"ciphertext": big}).status_code in (413, 422)
    assert a[0].get(f"/api/drafts/{uuid.uuid4()}").status_code == 404
    assert a[0].get("/api/drafts/not-a-uuid").status_code == 422
    from tests.conftest import new_client as nc
    assert nc(app).get("/api/drafts").status_code == 401


def test_draft_limit_and_account_deletion_removes_drafts(trio, app):
    from app.models import Draft
    a = trio["alice"]
    app.state.settings.max_drafts_per_user = 2
    for i in range(2):
        assert a[0].post("/api/drafts", headers=a[1], json={"ciphertext": armor(str(i))}).status_code == 201
    assert a[0].post("/api/drafts", headers=a[1], json={"ciphertext": armor("3")}).status_code == 409
    with app.state.session_factory() as db:
        assert db.query(Draft).count() == 2
    r = a[0].post("/api/account/delete", headers=a[1], json={"password": "correct horse 7 battery"})
    assert r.status_code in (204, 200), r.text
    with app.state.session_factory() as db:
        assert db.query(Draft).count() == 0


# ---- important and spam ----------------------------------------------------------------------------


def flags(who, mid, **kw):
    return who[0].post(f"/api/mailbox/inbox/{mid}/flags", headers=who[1], json=kw)


def ids(who, folder):
    return [i["id"] for i in who[0].get(f"/api/mailbox/{folder}").json()["items"]]


def test_spam_leaves_inbox_and_unread_counts_and_not_spam_brings_it_back(trio):
    a, b = trio["alice"], trio["bobby"]
    mid = send(a, "bobby", "spammy").json() and ids(b, "inbox")[0]
    send(a, "bobby", "fine")
    assert b[0].get("/api/summary").json()["inbox_unread"] == 2
    assert flags(b, mid, spam=True).status_code == 204
    assert mid not in ids(b, "inbox") and ids(b, "spam") == [mid]
    assert b[0].get("/api/summary").json()["inbox_unread"] == 1
    assert inbox(b)["unread"] == 1
    assert b[0].get(f"/api/mailbox/spam/{mid}").status_code == 200
    assert flags(b, mid, spam=False).status_code == 204
    assert mid in ids(b, "inbox") and ids(b, "spam") == []
    assert b[0].get(f"/api/mailbox/spam/{mid}").status_code == 404           # not in that view any more


def test_spam_clears_archive_and_hides_from_other_views(trio):
    a, b = trio["alice"], trio["bobby"]
    send(a, "bobby", "x")
    mid = ids(b, "inbox")[0]
    assert flags(b, mid, archived=True, starred=True, important=True).status_code == 204
    assert ids(b, "archive") == ids(b, "starred") == ids(b, "important") == [mid]
    assert flags(b, mid, spam=True).status_code == 204
    assert ids(b, "archive") == ids(b, "starred") == ids(b, "important") == [] and ids(b, "spam") == [mid]


def test_important_is_a_private_per_reader_view(trio):
    a, b = trio["alice"], trio["bobby"]
    send(a, "bobby", "x")
    mid = ids(b, "inbox")[0]
    assert ids(b, "important") == []
    assert flags(b, mid, important=True).status_code == 204
    assert ids(b, "important") == [mid] and mid in ids(b, "inbox")             # still in the inbox
    item = b[0].get(f"/api/mailbox/inbox/{mid}").json()
    assert item["important"] is True and item["spam"] is False
    assert flags(b, mid, important=False).status_code == 204 and ids(b, "important") == []


def test_other_accounts_cannot_flag_or_see_spam_and_important_and_sender_is_not_told(trio):
    a, b, m = trio["alice"], trio["bobby"], trio["mallory"]
    send(a, "bobby", "x")
    mid = ids(b, "inbox")[0]
    assert flags(m, mid, spam=True).status_code == 404 and flags(m, mid, important=True).status_code == 404
    flags(b, mid, spam=True)
    assert m[0].get("/api/mailbox/spam").json()["items"] == []
    sent = a[0].get("/api/mailbox/sent").json()["items"][0]
    assert "spam" not in sent and "important" not in sent                        # the sender's view never shows the reader's flags


def test_trashing_a_spam_message_works_and_unknown_view_is_rejected(trio):
    a, b = trio["alice"], trio["bobby"]
    send(a, "bobby", "x")
    mid = ids(b, "inbox")[0]
    flags(b, mid, spam=True)
    assert b[0].delete(f"/api/mailbox/spam/{mid}", headers=b[1]).status_code == 200
    assert ids(b, "spam") == [] and ids(b, "trash") == [mid]
    assert b[0].get("/api/mailbox/junk").status_code == 422


# ---- encrypted labels document -------------------------------------------------------------------------


def test_labels_document_is_private_versioned_and_refuses_plaintext(trio, app, tmp_path):
    a, m = trio["alice"], trio["mallory"]
    assert a[0].get("/api/labels").json() == {"version": 0, "ciphertext": None}
    put = lambda who, tag, base: who[0].put("/api/labels", headers=who[1], json={"ciphertext": armor(tag), "base_version": base})
    assert put(a, "labels one", 0).json() == {"version": 1}
    assert "labels one" in a[0].get("/api/labels").json()["ciphertext"]
    assert put(a, "stale write", 0).status_code == 409                       # a second tab that did not see version 1
    assert "labels one" in a[0].get("/api/labels").json()["ciphertext"]      # and it changed nothing
    assert put(a, "labels two", 1).json() == {"version": 2}
    assert m[0].get("/api/labels").json() == {"version": 0, "ciphertext": None}   # nobody else sees it
    assert put(m, "mallory", 0).json() == {"version": 1}
    assert "labels two" in a[0].get("/api/labels").json()["ciphertext"]
    assert a[0].put("/api/labels", headers=a[1], json={"ciphertext": "work, family", "base_version": 2}).status_code == 422
    assert a[0].put("/api/labels", json={"ciphertext": armor(), "base_version": 2}).status_code == 403
    assert a[0].put("/api/labels", headers=a[1], json={"ciphertext": armor(), "base_version": -1}).status_code == 422
    big = "-----BEGIN PGP MESSAGE-----\n\n" + "A" * (app.state.settings.max_labels_bytes + 10) + "\n-----END PGP MESSAGE-----"
    assert a[0].put("/api/labels", headers=a[1], json={"ciphertext": big, "base_version": 2}).status_code in (413, 422)
    assert new_client(app).get("/api/labels").status_code == 401


def test_generic_encrypted_documents_are_private_versioned_and_whitelisted(trio):
    a, m = trio["alice"], trio["mallory"]
    put = lambda who, kind, tag, base: who[0].put(f"/api/docs/{kind}", headers=who[1], json={"ciphertext": armor(tag), "base_version": base})
    assert a[0].get("/api/docs/contacts").json() == {"version": 0, "ciphertext": None}
    assert put(a, "contacts", "c1", 0).json() == {"version": 1}
    assert put(a, "contacts", "stale", 0).status_code == 409
    assert put(a, "contacts", "c2", 1).json() == {"version": 2}
    assert put(a, "chatfolders", "f1", 0).json() == {"version": 1}          # kinds do not share versions
    assert "c2" in a[0].get("/api/docs/contacts").json()["ciphertext"]
    assert m[0].get("/api/docs/contacts").json()["version"] == 0           # nobody else sees it
    assert put(a, "anything-else", "x", 0).status_code == 404               # only known kinds
    assert a[0].put("/api/docs/contacts", headers=a[1], json={"ciphertext": "plain text", "base_version": 2}).status_code == 422
    assert a[0].put("/api/docs/contacts", json={"ciphertext": armor(), "base_version": 2}).status_code == 403
