"""The scheduled-mail worker thread running inside a real server process (not a direct function call)."""
import sqlite3
import time
from datetime import datetime, timedelta

from tests.federation_harness import FakeTor, Instance

CT = "-----BEGIN PGP MESSAGE-----\n\nscheduled-worker-test\n-----END PGP MESSAGE-----"


def test_worker_inside_a_real_server_delivers_due_mail(tmp_path):
    inst = Instance("alpha", tmp_path, FakeTor(), extra_env={"TORMAIL_SCHEDULED_INTERVAL_SECONDS": "0.3"})
    inst.add_user("alice")
    inst.add_user("bobby")
    inst.start()
    try:
        a, b = inst.login("alice"), inst.login("bobby")
        when = (datetime.utcnow() + timedelta(hours=2)).replace(microsecond=0).isoformat() + "Z"
        r = a.post("/api/scheduled", json={"recipients": ["bobby"], "ciphertext": CT, "deliver_at": when})
        assert r.status_code == 201, r.text
        time.sleep(1.2)
        assert b.get("/api/mailbox/inbox").json()["items"] == []                 # not due: the worker leaves it alone
        con = sqlite3.connect(inst.db_path)                                      # make it due
        con.execute("update scheduled_mail set deliver_at = ?", ((datetime.utcnow() - timedelta(minutes=1)).isoformat(sep=" "),))
        con.commit()
        con.close()
        end = time.time() + 15
        items = []
        while time.time() < end and not items:
            time.sleep(0.3)
            items = b.get("/api/mailbox/inbox").json()["items"]
        assert len(items) == 1 and items[0]["sender"] == "alice"
        time.sleep(1.0)
        assert len(b.get("/api/mailbox/inbox").json()["items"]) == 1             # delivered exactly once
    finally:
        inst.stop()
