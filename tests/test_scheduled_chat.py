"""Scheduled chat messages: encrypted in the browser, held by the server, sent only if the member list is unchanged."""
from datetime import timedelta

from sqlalchemy import select

from app.models import ChatMessage
from app.models.base import utcnow
from app.services import scheduled
from tests.test_chat import CT, direct, group, say, trio  # noqa: F401  (trio is a fixture)


def when(minutes):
    return (utcnow() + timedelta(minutes=minutes)).replace(microsecond=0).isoformat() + "Z"


def schedule(p, chat, tag, minutes, code=201, version=None, cid=None):
    import uuid
    r = p.post(f"/{chat['id']}/scheduled", json={"ciphertext": CT.format(tag), "members_version": chat["members_version"] if version is None else version,
                                                  "client_id": cid or str(uuid.uuid4()), "deliver_at": when(minutes)})
    assert r.status_code == code, r.text
    return r


def run(app, minutes, notify=None):
    return scheduled.run_due_chat(app.state.session_factory, app.state.settings, now=utcnow() + timedelta(minutes=minutes), notify=notify)


def stored(app, chat_id):
    with app.state.session_factory() as db:
        return [m.ciphertext for m in db.scalars(select(ChatMessage).where(ChatMessage.chat_id == __import__("uuid").UUID(chat_id)))]


def test_scheduled_chat_message_waits_then_arrives_once_and_wakes_members(trio, app):
    a, b, _ = trio
    chat = direct(a, b)
    sid = schedule(a, chat, "later-text", 30).json()["id"]
    assert stored(app, chat["id"]) == [] and run(app, 5) == 0
    woken = []
    assert run(app, 31, notify=woken.append) == 1
    assert len(stored(app, chat["id"])) == 1 and b"later-text" in stored(app, chat["id"])[0]
    assert len(woken) == 1 and len(woken[0]) == 2                                   # both members are woken
    assert run(app, 60) == 0 and len(stored(app, chat["id"])) == 1                  # exactly once
    items = a.get(f"/{chat['id']}/scheduled").json()["items"]
    assert items[0]["id"] == sid and items[0]["state"] == "sent" and "ciphertext" not in items[0]
    seen = b.get(f"/{chat['id']}/messages").json()["items"]
    assert len(seen) == 1 and seen[0]["sender"] == "alice"


def test_changed_members_means_not_sent(trio, app):
    a, b, c = trio
    g = group(a, ["bobby"])
    sid = schedule(a, g, "for-old-members", 30).json()["id"]
    r = a.post(f"/{g['id']}/members", json={"usernames": ["carol"], "meta_ciphertext": CT.format("meta2"), "members_version": g["members_version"]})
    assert r.status_code == 204, r.text                                      # carol joins: the ciphertext does not include her key
    assert run(app, 31) == 0 and stored(app, g["id"]) == []
    item = [i for i in a.get(f"/{g['id']}/scheduled").json()["items"] if i["id"] == sid][0]
    assert item["state"] == "failed" and "changed" in item["error"]


def test_scheduling_checks_membership_version_time_limits_and_auth(trio, app):
    a, b, c = trio
    chat = direct(a, b)
    assert c.post(f"/{chat['id']}/scheduled", json={"ciphertext": CT.format("x"), "members_version": 0, "client_id": "6f1a1b0e-0000-4000-8000-000000000001", "deliver_at": when(30)}).status_code == 404
    assert c.get(f"/{chat['id']}/scheduled").status_code == 404                      # not a member: no listing either
    schedule(a, chat, "x", 0, code=422)                                              # too soon
    schedule(a, chat, "x", 60 * 24 * 40, code=422)                                   # too far
    schedule(a, chat, "x", 30, code=409, version=chat["members_version"] + 5)        # stale member list
    r = a.c.post(f"/api/chats/{chat['id']}/scheduled", json={"ciphertext": "plain", "members_version": chat["members_version"], "client_id": "6f1a1b0e-0000-4000-8000-000000000002", "deliver_at": when(30)}, headers=a.h)
    assert r.status_code == 422                                                      # not ciphertext
    assert a.c.post(f"/api/chats/{chat['id']}/scheduled", json={"ciphertext": CT.format("x"), "members_version": chat["members_version"], "client_id": "6f1a1b0e-0000-4000-8000-000000000003", "deliver_at": when(30)}).status_code == 403   # no CSRF
    for i in range(app.state.settings.scheduled_max_pending):
        schedule(a, chat, f"m{i}", 30)
    schedule(a, chat, "one too many", 30, code=422)


def test_cancel_ownership_and_other_members_never_see_it(trio, app):
    a, b, _ = trio
    chat = direct(a, b)
    sid = schedule(a, chat, "never", 30).json()["id"]
    assert b.get(f"/{chat['id']}/scheduled").json()["items"] == []                   # the other member cannot see it
    assert b.c.delete(f"/api/chats/{chat['id']}/scheduled/{sid}", headers=b.h).status_code == 404
    assert a.c.delete(f"/api/chats/{chat['id']}/scheduled/{sid}", headers=a.h).json() == {"result": "cancelled"}
    assert run(app, 60) == 0 and stored(app, chat["id"]) == []
