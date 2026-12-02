"""Cross-process wake-ups for chat long polls, using PostgreSQL LISTEN/NOTIFY (no extra service).

A writer's process wakes its own waiting clients directly (as before) and also sends NOTIFY with only user ids (no content, no chat ids).
Every process listens and wakes the waiting clients it holds for those users. A wake-up is only a hint to re-read: the data itself always comes
from the database through the normal authorised query, so a lost, duplicated or forged-looking notification cannot show anyone anything.
If the listener is down (or the database is SQLite) `healthy` is false and clients fall back to the periodic recheck, so delivery is never
worse than polling. On (re)connect every waiter is woken once, to catch anything missed while disconnected."""
from __future__ import annotations

import asyncio
import logging
import threading
import uuid

import psycopg
from sqlalchemy import text

log = logging.getLogger("tormail")
CHANNEL = "tormail_chat"
CHUNK = 100                      # ids per NOTIFY: 100 x 37 bytes stays far below PostgreSQL's 8000-byte payload limit


class ChatBus:
    def __init__(self, database_url: str, session_factory, waiters: dict) -> None:
        self.enabled = database_url.startswith("postgresql")
        self._dsn = database_url.replace("postgresql+psycopg://", "postgresql://", 1)
        self._sf, self._waiters = session_factory, waiters
        self.healthy = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()

    def ensure_started(self, loop: asyncio.AbstractEventLoop) -> None:
        if not self.enabled:
            return
        self._loop = loop                         # one loop in production; tests with a client per request get a new one each time
        if self._thread is not None:
            return
        with self._lock:
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="chat-bus", daemon=True)
                self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    # ---- sending ----
    def publish(self, user_ids: list[uuid.UUID], full: bool = False) -> None:
        """Best effort: a failure only means other processes find out at their next recheck."""
        if not self.enabled or not user_ids:
            return
        try:
            with self._sf() as db:
                for i in range(0, len(user_ids), CHUNK):
                    payload = ("F" if full else "N") + ",".join(str(u) for u in user_ids[i:i + CHUNK])
                    db.execute(text("select pg_notify(:c, :p)"), {"c": CHANNEL, "p": payload})
                db.commit()
        except Exception:  # noqa: BLE001
            log.warning("event=chat_notify_failed")

    # ---- receiving ----
    def _wake(self, uids: list[uuid.UUID] | None, full: bool) -> None:
        targets = list(self._waiters) if uids is None else uids
        for uid in targets:
            for ev in list(self._waiters.get(uid, ())):
                if full:
                    ev.full = True
                ev.set()

    def _call(self, uids, full: bool) -> None:
        try:
            if self._loop:
                self._loop.call_soon_threadsafe(self._wake, uids, full)
        except RuntimeError:
            pass                                                                    # loop already closed (shutdown)

    def _run(self) -> None:
        delay = 1.0
        while not self._stop.is_set():
            try:
                with psycopg.connect(self._dsn, autocommit=True, connect_timeout=10) as conn:
                    conn.execute(f"LISTEN {CHANNEL}")
                    self.healthy = True
                    delay = 1.0
                    self._call(None, False)                    # catch up on anything missed
                    while not self._stop.is_set():
                        for n in conn.notifies(timeout=1.0):
                            kind, ids = n.payload[:1], n.payload[1:]
                            try:
                                uids = [uuid.UUID(x) for x in ids.split(",") if x]
                            except ValueError:
                                continue
                            self._call(uids, kind == "F")
                        if self._stop.is_set():
                            break
            except Exception:  # noqa: BLE001
                log.warning("event=chat_bus_down")
            self.healthy = False
            if self._stop.wait(delay):
                return
            delay = min(delay * 2, 30.0)
