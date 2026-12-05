"""Scheduled send: the server holds finished ciphertext and sends it through the normal path when due."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.models import ScheduledMail
from app.models.base import utcnow
from app.services import scheduled
from tests.test_mailbox import armor, inbox, trio  # noqa: F401  (trio is a fixture)


def when(minutes):
    return (utcnow() + timedelta(minutes=minutes)).replace(microsecond=0).isoformat() + "Z"


def schedule(who, to, tag, minutes, code=201):
    c, h = who
    r = c.post("/api/scheduled", headers=h, json={"recipients": to if isinstance(to, list) else [to], "ciphertext": armor(tag), "deliver_at": when(minutes)})
    assert r.status_code == code, r.text
    return r


def run(app, minutes_ahead):
    return scheduled.run_due(app.state.session_factory, app.state.settings, now=utcnow() + timedelta(minutes=minutes_ahead))


def test_scheduled_mail_waits_then_arrives_once(trio, app):
    sid = schedule(trio["alice"], "bobby", "later-body", 60).json()["id"]
    assert inbox(trio["bobby"])["items"] == []                            # nothing yet
    assert run(app, 10) == 0 and inbox(trio["bobby"])["items"] == []      # not due
    assert run(app, 61) == 1
    box = inbox(trio["bobby"])["items"]
    assert len(box) == 1 and "later-body" in box[0]["ciphertext"] and box[0]["sender"] == "alice"
    assert run(app, 120) == 0 and len(inbox(trio["bobby"])["items"]) == 1  # never twice
    listing = trio["alice"][0].get("/api/scheduled").json()["items"]
    assert listing[0]["id"] == sid and listing[0]["state"] == "sent" and "ciphertext" not in listing[0]   # ciphertext dropped after sending
    with app.state.session_factory() as db:
        assert db.get(ScheduledMail, __import__("uuid").UUID(sid)).ciphertext == b""


def test_cancel_before_delivery_and_ownership(trio, app):
    sid = schedule(trio["alice"], "bobby", "never", 30).json()["id"]
    m = trio["mallory"]
    assert m[0].delete(f"/api/scheduled/{sid}", headers=m[1]).status_code == 404        # not yours
    assert m[0].get("/api/scheduled").json()["items"] == []                              # and invisible
    a = trio["alice"]
    assert a[0].delete(f"/api/scheduled/{sid}", headers=a[1]).json() == {"result": "cancelled"}
    assert run(app, 60) == 0 and inbox(trio["bobby"])["items"] == []
    assert a[0].delete(f"/api/scheduled/{sid}", headers=a[1]).status_code == 404         # already cancelled
    assert a[0].delete(f"/api/scheduled/{sid}").status_code == 403                       # CSRF


def test_validation_limits_and_auth(trio, app):
    schedule(trio["alice"], "bobby", "x", 0, code=422)                    # too soon
    schedule(trio["alice"], "bobby", "x", 60 * 24 * 40, code=422)         # too far
    a = trio["alice"]
    assert a[0].post("/api/scheduled", headers=a[1], json={"recipients": ["bobby"], "ciphertext": "plain", "deliver_at": when(30)}).status_code == 422
    assert a[0].post("/api/scheduled", headers=a[1], json={"recipients": ["bad name!"], "ciphertext": armor(), "deliver_at": when(30)}).status_code == 422
    assert a[0].post("/api/scheduled", json={"recipients": ["bobby"], "ciphertext": armor(), "deliver_at": when(30)}).status_code == 403
    for i in range(app.state.settings.scheduled_max_pending):
        schedule(a, "bobby", f"m{i}", 30)
    schedule(a, "bobby", "one too many", 30, code=422)


def test_failures_are_reported_not_lost(trio, app):
    a = trio["alice"]
    sid = schedule(a, "nobodyhere", "x", 30).json()["id"]                 # recipient does not exist
    assert run(app, 31) == 0
    item = [i for i in a[0].get("/api/scheduled").json()["items"] if i["id"] == sid][0]
    assert item["state"] == "failed" and "nobodyhere" in item["error"]
    assert a[0].delete(f"/api/scheduled/{sid}", headers=a[1]).json() == {"result": "cancelled"}


def test_send_limit_retries_later_then_succeeds(trio, app):
    a = trio["alice"]
    app.state.settings.send_per_hour = 1
    schedule(a, "bobby", "one", 30)
    schedule(a, "bobby", "two", 31)
    assert run(app, 32) == 1                                              # second hits the hourly limit
    states = sorted(i["state"] for i in a[0].get("/api/scheduled").json()["items"])
    assert states == ["pending", "sent"]
    app.state.settings.send_per_hour = 100
    assert run(app, 32 + 61) == 1 and len(inbox(trio["bobby"])["items"]) == 2


def test_suspended_sender_does_not_send(trio, app):
    from app.models import User
    schedule(trio["alice"], "bobby", "x", 30)
    with app.state.session_factory() as db:
        u = db.scalar(select(User).where(User.username == "alice"))
        u.suspended_at = utcnow()
        db.commit()
    assert run(app, 31) == 0 and inbox(trio["bobby"])["items"] == []
