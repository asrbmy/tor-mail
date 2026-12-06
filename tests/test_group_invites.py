"""Group permissions (who may write) and consent-based invitations."""
import pytest

from tests.test_chat import CT, P, group, say


@pytest.fixture
def trio(app):
    return P(app, "alice"), P(app, "bobby"), P(app, "carol")


def put(p, path, **kw):
    return p.c.put("/api/chats" + path, headers=p.h, **kw)


def delete(p, path):
    return p.c.delete("/api/chats" + path, headers=p.h)


def invite(p, chat, name, ver=None, meta="m2"):
    return p.post(f"/{chat['id']}/invites", json={"username": name, "members_version": chat["members_version"] if ver is None else ver,
                                                  "meta_ciphertext": CT.format(meta)})


def test_send_policy_admins_only_blocks_members_but_not_admins(trio):
    a, b, _c = trio
    g = group(a, ["bobby"])
    assert say(b, g).status_code == 201
    assert put(b, f"/{g['id']}/policy", json={"send_policy": "admins"}).status_code == 403
    assert put(a, f"/{g['id']}/policy", json={"send_policy": "admins"}).status_code == 204
    assert say(b, g).status_code == 403
    assert say(a, g).status_code == 201
    assert b.get(f"/{g['id']}").json()["send_policy"] == "admins"
    assert put(a, f"/{g['id']}/policy", json={"send_policy": "everyone"}).status_code == 422
    assert put(a, f"/{g['id']}/policy", json={"send_policy": "all"}).status_code == 204
    assert say(b, g).status_code == 201


def test_policy_is_for_groups_only(trio):
    a, b, _c = trio
    d = a.post("", json={"kind": "direct", "username": "bobby"}).json()
    assert put(a, f"/{d['id']}/policy", json={"send_policy": "admins"}).status_code == 422


def test_invitation_flow_accept_joins_with_the_prepared_details(trio):
    a, b, c = trio
    g = group(a, ["bobby"])
    r = invite(a, g, "carol", meta="for-carol")
    assert r.status_code == 201, r.text
    assert c.get(f"/{g['id']}").status_code == 404                       # not a member yet, and no existence oracle
    items = c.get("/invites").json()["items"]
    assert [i["inviter"] for i in items] == ["alice"] and "meta" not in str(items)
    assert a.get(f"/{g['id']}/invites").json()["items"][0]["invitee"] == "carol"
    assert b.get(f"/{g['id']}/invites").status_code == 403               # members cannot see them
    ok = c.post(f"/invites/{items[0]['id']}/accept", json={})
    assert ok.status_code == 200 and ok.json()["chat_id"] == g["id"]
    got = c.get(f"/{g['id']}").json()
    assert sorted(m["username"] for m in got["members"]) == ["alice", "bobby", "carol"] and got["members_version"] == g["members_version"] + 1
    assert "for-carol" in got["meta_ciphertext"]
    assert c.get("/invites").json()["items"] == []


def test_only_admins_invite_and_invalid_targets_are_refused(trio):
    a, b, c = trio
    g = group(a, ["bobby"])
    assert invite(b, g, "carol").status_code == 403
    assert invite(a, g, "bobby").status_code == 422                       # already a member
    assert invite(a, g, "nobody").status_code == 404
    assert invite(a, g, "carol", ver=99).status_code == 409
    d = a.post("", json={"kind": "direct", "username": "carol"}).json()
    assert invite(a, d, "bobby").status_code == 422


def test_invitation_is_void_if_membership_changed_and_can_be_declined_or_cancelled(trio):
    a, b, c = trio
    g = group(a, ["bobby"])
    invite(a, g, "carol")
    # someone leaves meanwhile: the prepared details no longer match
    assert delete(b, f"/{g['id']}/members/bobby").status_code == 204
    inv = c.get("/invites").json()["items"][0]
    r = c.post(f"/invites/{inv['id']}/accept", json={})
    assert r.status_code == 422 and "invite you again" in r.text
    assert c.get(f"/{g['id']}").status_code == 404
    assert c.get("/invites").json()["items"] == []
    # decline
    g2 = group(a, ["bobby"], "two")
    invite(a, g2, "carol")
    inv = c.get("/invites").json()["items"][0]
    assert c.c.delete(f"/api/chats/invites/{inv['id']}", headers=c.h).status_code == 204
    assert c.c.delete(f"/api/chats/invites/{inv['id']}", headers=c.h).status_code == 404
    # cancel by an admin; someone else cannot accept it
    invite(a, g2, "carol")
    inv = a.get(f"/{g2['id']}/invites").json()["items"][0]
    assert b.c.post(f"/api/chats/invites/{inv['id']}/accept", json={}, headers=b.h).status_code == 404
    assert delete(b, f"/{g2['id']}/invites/{inv['id']}").status_code == 403
    assert delete(a, f"/{g2['id']}/invites/{inv['id']}").status_code == 204
    assert c.get("/invites").json()["items"] == []


def test_invites_only_users_cannot_be_added_directly(trio):
    a, b, c = trio
    assert c.c.put("/api/chats/invites-only", json={"invites_only": True}, headers=c.h).status_code == 204
    r = a.post("", json={"kind": "group", "members": ["bobby", "carol"], "meta_ciphertext": CT.format("x")})
    assert r.status_code == 422 and "carol" in r.text and "invitation" in r.text
    g = group(a, ["bobby"])
    r = a.post(f"/{g['id']}/members", json={"usernames": ["carol"], "members_version": g["members_version"], "meta_ciphertext": CT.format("y")})
    assert r.status_code == 422
    assert invite(a, g, "carol").status_code == 201
    assert c.get("/invites").json()["invites_only"] is True


def test_expired_invitation_is_gone(app, trio):
    from datetime import timedelta

    from sqlalchemy import update

    from app.models import ChatInvite, utcnow
    a, b, c = trio
    g = group(a, ["bobby"])
    invite(a, g, "carol")
    with app.state.session_factory() as db:
        db.execute(update(ChatInvite).values(created_at=utcnow() - timedelta(days=8)))
        db.commit()
    assert c.get("/invites").json()["items"] == []
