"""Operator functions. By design this module can count and manage accounts and report health, and nothing else:
there is no function here (or anywhere in the admin API) that reads, lists or decrypts message content, subjects,
attachments, contacts or keys. Tests enforce that."""
from __future__ import annotations

import json
import os
import resource
import shutil
import time
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from app.models import (AppSetting, Chat, ChatBlob, ChatMessage, Message, SecurityEvent, User, UserSession, utcnow)

EVENT_RETENTION = timedelta(days=30)
KNOWN_EVENTS = {"admin_login", "admin_suspend", "admin_unsuspend", "admin_setting", "admin_promote", "admin_demote", "server_error", "database_error"}


class AdminError(Exception):
    pass


class NotFound(AdminError):
    pass


class Refused(AdminError):
    pass


def record(db: Session, kind: str, detail: str = "", now: datetime | None = None) -> None:
    """Appends to the audit trail. The caller commits."""
    if kind not in KNOWN_EVENTS:
        raise ValueError(f"unknown event kind: {kind}")
    db.add(SecurityEvent(kind=kind, detail=detail[:200], created_at=now or utcnow()))


def purge_events(db: Session, now: datetime | None = None) -> int:
    cutoff = (now or utcnow()) - EVENT_RETENTION
    res = db.execute(delete(SecurityEvent).where(SecurityEvent.created_at < cutoff))
    return res.rowcount or 0


# ---- run-time switches ---------------------------------------------------------------------------------------


def registration_open(db: Session) -> bool:
    row = db.get(AppSetting, "registration_open")
    return row is None or row.value == "1"


def set_registration(db: Session, admin: User, open_: bool) -> None:
    row = db.get(AppSetting, "registration_open")
    if row is None:
        db.add(AppSetting(key="registration_open", value="1" if open_ else "0"))
    else:
        row.value = "1" if open_ else "0"
    record(db, "admin_setting", f"registration_open={'yes' if open_ else 'no'} by {admin.username}")
    db.commit()


# ---- accounts ----------------------------------------------------------------------------------------------------


def list_users(db: Session, query: str = "", limit: int = 50, offset: int = 0) -> dict:
    """Account facts only: name, dates, status. Not who talks to whom, not how much, not what."""
    stmt = select(User.username, User.created_at, User.last_login_at, User.suspended_at, User.is_admin).order_by(User.created_at.desc())
    if query:
        stmt = stmt.where(User.username.like(query.lower().replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%", escape="\\"))
    rows = db.execute(stmt.limit(limit + 1).offset(offset)).all()
    return {"items": [{"username": r[0], "created_at": _iso(r[1]), "last_login_at": _iso(r[2]), "suspended": r[3] is not None, "admin": bool(r[4])}
                      for r in rows[:limit]], "has_more": len(rows) > limit}


def _target(db: Session, username: str) -> User:
    user = db.scalar(select(User).where(User.username == username.lower()))
    if user is None:
        raise NotFound
    return user


def suspend(db: Session, admin: User, username: str, now: datetime | None = None) -> None:
    """Blocks sign-in and ends every session. Messages and keys are untouched (and stay unreadable to the operator)."""
    target = _target(db, username)
    if target.id == admin.id:
        raise Refused("You cannot suspend yourself.")
    if target.is_admin:
        raise Refused("Remove the administrator role (from the server command line) before suspending this account.")
    if target.suspended_at is None:
        target.suspended_at = now or utcnow()
        db.execute(delete(UserSession).where(UserSession.user_id == target.id))
        record(db, "admin_suspend", f"{target.username} by {admin.username}")
    db.commit()


def unsuspend(db: Session, admin: User, username: str) -> None:
    target = _target(db, username)
    if target.suspended_at is not None:
        target.suspended_at = None
        record(db, "admin_unsuspend", f"{target.username} by {admin.username}")
    db.commit()


def set_admin(db: Session, username: str, value: bool) -> None:
    """Server-side command line only (scripts/admin.py): the web interface cannot create administrators."""
    target = _target(db, username)
    target.is_admin = value
    record(db, "admin_promote" if value else "admin_demote", target.username)
    db.commit()


# ---- events ----------------------------------------------------------------------------------------------------


def events(db: Session, limit: int = 100) -> list[dict]:
    rows = db.scalars(select(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(min(limit, 500)))
    return [{"at": _iso(e.created_at), "kind": e.kind, "detail": e.detail} for e in rows]


# ---- health and resources ----------------------------------------------------------------------------------




def _cached(cache: dict, key: str, ttl: float, fn):
    now = time.monotonic()
    hit = cache.get(key)
    if hit and now - hit[0] < ttl:
        return hit[1]
    value = fn()
    cache[key] = (now, value)
    return value


def _iso(dt: datetime | None) -> str | None:
    return dt.replace(microsecond=0).isoformat() + "Z" if dt else None


def _counts(db: Session) -> dict:
    """Totals only. No per-user figures, nothing that reveals who talks to whom."""
    one = lambda stmt: db.scalar(stmt) or 0  # noqa: E731
    return {
        "accounts": one(select(func.count()).select_from(User)),
        "suspended_accounts": one(select(func.count()).select_from(User).where(User.suspended_at.is_not(None))),
        "active_sessions": one(select(func.count()).select_from(UserSession).where(UserSession.expires_at > utcnow())),
        "chats": one(select(func.count()).select_from(Chat)),
        "chat_messages": one(select(func.count()).select_from(ChatMessage)),
        "mail_messages": one(select(func.count()).select_from(Message)),
        "stored_bytes": one(select(func.coalesce(func.sum(ChatMessage.size_bytes), 0)))
        + one(select(func.coalesce(func.sum(Message.size_bytes), 0)))
        + one(select(func.coalesce(func.sum(ChatBlob.size_bytes), 0))),
    }


def _db_size(db: Session, engine) -> int | None:
    try:
        if engine.dialect.name == "postgresql":
            return db.scalar(text("select pg_database_size(current_database())"))
        path = engine.url.database
        return os.path.getsize(path) if path and path != ":memory:" else None
    except Exception:  # noqa: BLE001 - a missing figure must not break the dashboard
        return None


def _memory() -> dict:
    out = {"process_max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)}
    try:
        info = {}
        for line in Path("/proc/meminfo").read_text().splitlines()[:6]:
            k, v = line.split(":")
            info[k] = int(v.split()[0])
        out["host_memory_total_mb"] = round(info["MemTotal"] / 1024)
        out["host_memory_available_mb"] = round(info["MemAvailable"] / 1024)
    except (OSError, KeyError, ValueError):
        pass
    return out


def read_status_file(directory: str, name: str) -> dict | None:
    """Host-side scripts (backup, updater) write small JSON status files into a directory that is mounted read-only into
    the app. The dashboard only reads them; it cannot run a backup or an update (the app has no such power)."""
    try:
        path = Path(directory) / name
        if path.stat().st_size > 20_000:
            return None
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def overview(db: Session, app_state, now: datetime | None = None) -> dict:
    cache = app_state.__dict__.setdefault("admin_cache", {})      # per application instance, never shared
    s = app_state.settings
    t0 = time.perf_counter()
    db.execute(text("select 1"))
    db_ms = round((time.perf_counter() - t0) * 1000, 2)
    disk = shutil.disk_usage("/")
    pool = app_state.engine.pool
    m = app_state.metrics.snapshot()
    waiters = sum(len(v) for v in app_state.chat_waiters.values())
    return {
        "health": {"database": "ok", "database_latency_ms": db_ms, "shutting_down": bool(app_state.shutting_down),
                   "uptime_seconds": int(time.time() - app_state.started_at)},
        "service": {"environment": s.env, "registration_open": registration_open(db)},
        "counts": _cached(cache, "counts", 30, lambda: _counts(db)),
        "resources": {**_memory(), "load_average": [round(x, 2) for x in os.getloadavg()], "disk_total_gb": round(disk.total / 1e9, 1),
                      "disk_free_gb": round(disk.free / 1e9, 1), "database_bytes": _cached(cache, "dbsize", 60, lambda: _db_size(db, app_state.engine)),
                      "open_long_polls": waiters,
                      "db_pool": {"size": getattr(pool, "size", lambda: None)(), "checked_out": getattr(pool, "checkedout", lambda: None)()}},
        "traffic": m,
        "backups": read_status_file(s.status_dir, "backup.json"),
        "release": read_status_file(s.status_dir, "release.json"),
    }
