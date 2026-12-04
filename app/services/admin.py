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

from app.config import Settings
from app.models import (AppSetting, AuditLog, Chat, ChatBlob, ChatMessage, Message, MessageRecipient, SecurityEvent, User, UserSession, utcnow)
from app.security import secretbox
from app.services import audit

EVENT_RETENTION = timedelta(days=30)
KNOWN_EVENTS = {"admin_login", "admin_suspend", "admin_unsuspend", "admin_setting", "admin_promote", "admin_demote", "server_error", "database_error",
                "login_failed", "rate_limited", "session_revoked", "account_deleted_by_admin", "account_deleted", "registration_closed_attempt"}
FOLDED_EVENTS = {"login_failed", "rate_limited", "registration_closed_attempt"}      # high volume: one row per minute with a count

# ---- roles (least privilege). Granted only from the server command line; nobody can create or raise an administrator in the web UI.
ROLES = ("owner", "security", "support", "operator")
ALL = set(ROLES)
PERMISSIONS: dict[str, set[str]] = {
    "overview": ALL, "health": ALL,
    "users.view": {"owner", "security", "support"},
    "users.suspend": {"owner", "security", "support"},
    "users.revoke_sessions": {"owner", "security"},
    "users.delete": {"owner"},
    "security.view": {"owner", "security"},
    "errors.view": {"owner", "security", "operator"},
    "audit.view": {"owner", "security"},
    "delivery.view": {"owner", "operator"},
    "backups.view": {"owner", "operator"},
    "releases.view": {"owner", "operator"},
    "settings.registration": {"owner"},
    "federation.view": {"owner", "security", "operator"},
    "federation.manage": {"owner"},
    "admins.view": {"owner"},
    "admins.remove": {"owner"},
}


def role_of(user: User) -> str | None:
    return user.admin_role if user.is_admin and user.admin_role in ROLES else None


def can(user: User, permission: str) -> bool:
    role = role_of(user)
    return role is not None and role in PERMISSIONS.get(permission, set())


def permissions_for(user: User) -> list[str]:
    return sorted(p for p in PERMISSIONS if can(user, p))



class AdminError(Exception):
    pass


class NotFound(AdminError):
    pass


class Refused(AdminError):
    pass


def record(db: Session, kind: str, detail: str = "", now: datetime | None = None) -> None:
    """Appends a security/operational event. The caller commits. High-volume kinds are folded into one row per minute."""
    if kind not in KNOWN_EVENTS:
        raise ValueError(f"unknown event kind: {kind}")
    now = now or utcnow()
    if kind in FOLDED_EVENTS:
        recent = db.scalar(select(SecurityEvent).where(SecurityEvent.kind == kind, SecurityEvent.created_at >= now - timedelta(seconds=60))
                           .order_by(SecurityEvent.created_at.desc()).limit(1).with_for_update())
        if recent is not None:
            recent.count += 1
            return
    db.add(SecurityEvent(kind=kind, detail=detail[:200], created_at=now, count=1))


def mark_purge(db: Session) -> None:
    """Remembers when the maintenance job last ran, for the health page. The caller commits."""
    value = utcnow().strftime("%Y-%m-%d %H:%M UTC")
    row = db.get(AppSetting, "last_purge_at")
    if row is None:
        db.add(AppSetting(key="last_purge_at", value=value))
    else:
        row.value = value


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
    audit.write(db, admin.username, role_of(admin) or "", "setting_change", "registration", "ok", f"open={'yes' if open_ else 'no'}")
    db.commit()


# ---- accounts ----------------------------------------------------------------------------------------------------


def list_users(db: Session, query: str = "", limit: int = 50, offset: int = 0, status: str = "") -> dict:
    """Account facts only: name, dates, status. Not who talks to whom, not what."""
    stmt = select(User.username, User.created_at, User.last_login_at, User.suspended_at, User.is_admin, User.admin_role).order_by(User.created_at.desc())
    if query:
        stmt = stmt.where(User.username.like(query.lower().replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_") + "%", escape="\\"))
    if status == "suspended":
        stmt = stmt.where(User.suspended_at.is_not(None))
    elif status == "active":
        stmt = stmt.where(User.suspended_at.is_(None))
    elif status == "admin":
        stmt = stmt.where(User.is_admin.is_(True))
    rows = db.execute(stmt.limit(limit + 1).offset(offset)).all()
    return {"items": [{"username": r[0], "created_at": _iso(r[1]), "last_login_at": _iso(r[2]), "suspended": r[3] is not None, "admin": bool(r[4]),
                       "role": r[5] if r[4] else None} for r in rows[:limit]], "has_more": len(rows) > limit}


def _target(db: Session, username: str) -> User:
    user = db.scalar(select(User).where(User.username == username.lower()))
    if user is None:
        raise NotFound
    return user


def user_detail(db: Session, username: str) -> dict:
    """Facts an operator needs to help with an account. Storage is a total of encrypted bytes, not a list of anything."""
    u = _target(db, username)
    one = lambda stmt: db.scalar(stmt) or 0  # noqa: E731
    mail_in = one(select(func.coalesce(func.sum(Message.size_bytes), 0)).join(MessageRecipient, MessageRecipient.message_id == Message.id).where(MessageRecipient.recipient_id == u.id))
    mail_out = one(select(func.coalesce(func.sum(Message.size_bytes), 0)).where(Message.sender_id == u.id))
    chat_blobs = one(select(func.coalesce(func.sum(ChatBlob.size_bytes), 0)).where(ChatBlob.uploader_id == u.id))
    return {
        "username": u.username, "created_at": _iso(u.created_at), "last_login_at": _iso(u.last_login_at),
        "suspended": u.suspended_at is not None, "suspended_at": _iso(u.suspended_at), "role": role_of(u),
        "sessions": one(select(func.count()).select_from(UserSession).where(UserSession.user_id == u.id, UserSession.expires_at > utcnow())),
        "storage": {"mail_received_bytes": mail_in, "mail_sent_bytes": mail_out, "chat_attachment_bytes": chat_blobs,
                    "total_bytes": mail_in + mail_out + chat_blobs},
        "actions_on_this_account": audit.entries(db, 20, 0, target=u.username)["items"],
    }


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
        audit.write(db, admin.username, role_of(admin) or "", "account_suspend", target.username)
    db.commit()


def unsuspend(db: Session, admin: User, username: str) -> None:
    target = _target(db, username)
    if target.suspended_at is not None:
        target.suspended_at = None
        audit.write(db, admin.username, role_of(admin) or "", "account_unsuspend", target.username)
    db.commit()


def revoke_sessions(db: Session, admin: User, username: str) -> int:
    """Signs the account out everywhere (for example after a suspected compromise). It can sign in again with its password."""
    target = _target(db, username)
    res = db.execute(delete(UserSession).where(UserSession.user_id == target.id))
    n = res.rowcount or 0
    audit.write(db, admin.username, role_of(admin) or "", "sessions_revoke", target.username, "ok", f"revoked={n}")
    record(db, "session_revoked", "")
    db.commit()
    return n


def delete_user(db: Session, admin: User, username: str, confirm: str) -> None:
    """Deletes an account under the retention rule documented in auth.purge_account. Needs the username typed again."""
    from app.services.auth import purge_account       # local import: auth imports this module
    target = _target(db, username)
    if confirm.lower() != target.username:
        raise Refused("Type the account name exactly to confirm.")
    if target.id == admin.id:
        raise Refused("You cannot delete your own account here.")
    if target.is_admin:
        raise Refused("Remove the administrator role (from the server command line) before deleting this account.")
    name = target.username
    purge_account(db, target.id)
    audit.write(db, admin.username, role_of(admin) or "", "account_delete", name)
    record(db, "account_deleted_by_admin", "")
    db.commit()


def admins(db: Session) -> list[dict]:
    rows = db.execute(select(User.username, User.admin_role, User.last_login_at).where(User.is_admin.is_(True)).order_by(User.username)).all()
    return [{"username": r[0], "role": r[1], "last_login_at": _iso(r[2])} for r in rows]


def remove_admin(db: Session, owner: User, username: str) -> None:
    """The web interface can only take rights away. Giving or changing a role is a server command-line action."""
    target = _target(db, username)
    if not target.is_admin:
        raise NotFound
    if target.id == owner.id:
        raise Refused("Use the server command line to remove your own role.")
    if target.admin_role == "owner" and db.scalar(select(func.count()).select_from(User).where(User.is_admin.is_(True), User.admin_role == "owner")) <= 1:
        raise Refused("At least one owner must remain.")
    old = target.admin_role
    target.is_admin, target.admin_role = False, None
    audit.write(db, owner.username, role_of(owner) or "", "role_remove", target.username, "ok", f"was={old}")
    db.commit()


def set_admin(db: Session, username: str, role: str | None) -> None:
    """Server-side command line only (scripts/admin.py): the web interface cannot create or raise administrators."""
    if role is not None and role not in ROLES:
        raise ValueError("unknown role")
    target = _target(db, username)
    target.is_admin, target.admin_role = role is not None, role
    audit.write(db, "server-cli", "cli", "role_grant" if role else "role_remove", target.username, "ok", f"role={role or '-'}")
    db.commit()


def _seal_totp(settings: Settings, user: User, secret: str) -> str:
    if not settings.secret_key:                   # only possible outside production, where the key is random per process and sealing would lock admins out on restart
        return secret
    return secretbox.seal(settings.secret_key, "totp", str(user.id), secret)


def mfa_enroll(db: Session, settings: Settings, username: str) -> tuple[str, str]:
    """Server command line only. Returns (secret, otpauth URI), shown once. Replaces any earlier authenticator."""
    from app.security import totp
    target = _target(db, username)
    if not target.is_admin:
        raise Refused("Only administrator accounts use an authenticator.")
    secret = totp.new_secret()
    target.totp_secret, target.totp_last_step = _seal_totp(settings, target, secret), None
    audit.write(db, "server-cli", "cli", "mfa_enable", target.username, "ok", "")
    db.commit()
    return secret, totp.provisioning_uri(secret, target.username)


def mfa_seal_all(db: Session, settings: Settings) -> int:
    """Seals authenticator secrets written before sealing existed. Returns how many were converted."""
    if not settings.secret_key:
        raise Refused("TORMAIL_SECRET_KEY is not set, so nothing can be sealed.")
    n = 0
    for u in db.scalars(select(User).where(User.totp_secret.is_not(None))):
        if not secretbox.is_sealed(u.totp_secret):
            u.totp_secret = _seal_totp(settings, u, u.totp_secret)
            n += 1
    if n:
        audit.write(db, "server-cli", "cli", "mfa_seal", "-", "ok", f"{n} sealed")
    db.commit()
    return n


def mfa_remove(db: Session, username: str) -> None:
    target = _target(db, username)
    target.totp_secret, target.totp_last_step = None, None
    audit.write(db, "server-cli", "cli", "mfa_disable", target.username, "ok", "")
    db.commit()


# ---- events ----------------------------------------------------------------------------------------------------


def events(db: Session, limit: int = 100, kind: str = "", offset: int = 0, kinds: set[str] | None = None) -> dict:
    stmt = select(SecurityEvent).order_by(SecurityEvent.created_at.desc())
    if kind:
        stmt = stmt.where(SecurityEvent.kind == kind)
    if kinds is not None:
        stmt = stmt.where(SecurityEvent.kind.in_(kinds))
    rows = db.scalars(stmt.limit(min(limit, 500) + 1).offset(offset)).all()
    n = min(limit, 500)
    return {"items": [{"at": _iso(e.created_at), "kind": e.kind, "detail": e.detail, "count": e.count} for e in rows[:n]], "has_more": len(rows) > n}


def security_summary(db: Session, now: datetime | None = None) -> dict:
    now = now or utcnow()
    out: dict = {}
    for label, span in (("last_24h", timedelta(hours=24)), ("last_7d", timedelta(days=7))):
        rows = db.execute(select(SecurityEvent.kind, func.coalesce(func.sum(SecurityEvent.count), 0)).where(SecurityEvent.created_at >= now - span).group_by(SecurityEvent.kind)).all()
        out[label] = {k: int(v) for k, v in rows}
    out["audit_chain"] = audit.verify(db)
    out["alerts"] = alerts(db, now)
    return out


ALERT_RULES = (            # (audit action, threshold in the last hour, message)
    ("admin_login_failed", 3, "Repeated failed administrator sign-ins in the last hour."),
    ("denied", 3, "Repeated denied administrator actions (missing permission or wrong password) in the last hour."),
    ("sessions_revoke", 5, "Many sessions were revoked in the last hour."),
    ("account_delete", 3, "Several accounts were deleted in the last hour."),
)


def alerts(db: Session, now: datetime | None = None) -> list[dict]:
    """Rule-based flags for unusual administrative activity, computed from the audit log. These are prompts to look, not proof of anything."""
    now = now or utcnow()
    rows = dict(db.execute(select(AuditLog.action, func.count()).where(AuditLog.created_at >= now - timedelta(hours=1)).group_by(AuditLog.action)).all())
    return [{"action": a, "count": rows[a], "message": m} for a, n, m in ALERT_RULES if rows.get(a, 0) >= n]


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
        "new_accounts_24h": one(select(func.count()).select_from(User).where(User.created_at >= utcnow() - timedelta(hours=24))),
        "new_accounts_7d": one(select(func.count()).select_from(User).where(User.created_at >= utcnow() - timedelta(days=7))),
        "active_accounts_30d": one(select(func.count()).select_from(User).where(User.last_login_at >= utcnow() - timedelta(days=30), User.suspended_at.is_(None))),
        "deleted_accounts_30d": one(select(func.coalesce(func.sum(SecurityEvent.count), 0)).where(
            SecurityEvent.kind.in_(["account_deleted", "account_deleted_by_admin"]), SecurityEvent.created_at >= utcnow() - timedelta(days=30))),
        "attachment_bytes": one(select(func.coalesce(func.sum(ChatBlob.size_bytes), 0))),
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


def delivery(db: Session, app_state, now: datetime | None = None) -> dict:
    """Operational delivery picture. There is no outbound queue: a message is written to the database in one transaction when
    it is sent, so nothing 'waits for delivery'. What can be monitored is storage, expiry backlog and failures."""
    now = now or utcnow()
    one = lambda stmt: db.scalar(stmt) or 0  # noqa: E731
    expired = select(func.count()).select_from(ChatMessage).where(ChatMessage.expires_at.is_not(None), ChatMessage.expires_at < now, ChatMessage.ciphertext.is_not(None))
    oldest = db.scalar(select(func.min(ChatMessage.expires_at)).where(ChatMessage.expires_at.is_not(None), ChatMessage.expires_at < now, ChatMessage.ciphertext.is_not(None)))
    m = app_state.metrics.snapshot()
    failures = db.execute(select(func.coalesce(func.sum(SecurityEvent.count), 0)).where(
        SecurityEvent.kind.in_(["server_error", "database_error"]), SecurityEvent.created_at >= now - timedelta(hours=24))).scalar() or 0
    return {
        "model": "Messages are stored in one database transaction when sent. There is no delivery queue: nothing is 'pending' and nothing is 'retried by the server'. "
                 "If a send fails the sender's browser retries with the same message id, which the server de-duplicates.",
        "pending_delivery": 0, "failed_delivery_attempts_24h": int(failures),
        "stored": {"chat_messages": one(select(func.count()).select_from(ChatMessage)), "mail_messages": one(select(func.count()).select_from(Message)),
                   "chat_messages_last_24h": one(select(func.count()).select_from(ChatMessage).where(ChatMessage.created_at >= now - timedelta(hours=24))),
                   "mail_messages_last_24h": one(select(func.count()).select_from(Message).where(Message.created_at >= now - timedelta(hours=24))),
                   "attachment_bytes": one(select(func.coalesce(func.sum(ChatBlob.size_bytes), 0))),
                   "unattached_attachment_bytes": one(select(func.coalesce(func.sum(ChatBlob.size_bytes), 0)).where(ChatBlob.message_id.is_(None)))},
        "expiry_backlog": {"expired_not_yet_purged": one(expired), "oldest_overdue_seconds": int((now - oldest).total_seconds()) if oldest else 0},
        "connections": {"open_long_polls": sum(len(v) for v in app_state.chat_waiters.values()), "in_flight_requests": m.get("in_flight")},
        "errors": {"server_errors_since_start": m["responses"].get("5xx", 0), "rate_limited_since_start": m.get("rate_limited_429")},
        "latency_ms": {"p50": m.get("latency_ms_p50"), "p95": m.get("latency_ms_p95")},
    }


def _federation_health(db: Session, app_state) -> dict:
    """Off, or real checks: the worker thread is alive and Tor's SOCKS port accepts a connection. Dead jobs make it `degraded`."""
    from app.federation.transport import socks_reachable
    from app.models import FederationJob
    s = app_state.settings
    if not s.federation_enabled:
        return {"name": "Federation", "state": "ok", "detail": "off (standalone server)"}
    worker = getattr(app_state, "federation_worker", None)
    if worker is None or not worker.is_alive():
        return {"name": "Federation", "state": "down", "detail": "delivery worker is not running"}
    if not socks_reachable(s.federation_socks_proxy):
        return {"name": "Federation", "state": "down", "detail": "Tor SOCKS port not reachable; queued messages wait"}
    dead = db.scalar(select(func.count()).select_from(FederationJob).where(FederationJob.status == "dead")) or 0
    return {"name": "Federation", "state": "degraded" if dead else "ok", "detail": f"{dead} undeliverable message(s)" if dead else "worker running, Tor reachable"}


def health(db: Session, app_state) -> dict:
    """Real checks only. Anything the app cannot observe from inside its container is reported as 'unknown', never as 'ok'."""
    s = app_state.settings
    t0 = time.perf_counter()
    try:
        db.execute(text("select 1"))
        db_state, db_ms = "ok", round((time.perf_counter() - t0) * 1000, 2)
    except Exception:  # noqa: BLE001 - reporting the failure is the point
        db_state, db_ms = "down", None
    pool = app_state.engine.pool
    sock = s.socket_path if s.env == "production" else ""
    sock_state = "unknown" if not sock else ("ok" if Path(sock).is_socket() else "missing")
    last_purge = db.get(AppSetting, "last_purge_at")
    tor = read_status_file(s.status_dir, "tor.json")
    backup = read_status_file(s.status_dir, "backup.json")
    m = app_state.metrics.snapshot()
    total = max(m["requests_since_start"], 1)
    return {
        "services": [
            {"name": "Application", "state": "shutting_down" if app_state.shutting_down else "ok", "detail": f"up {int(time.time() - app_state.started_at)} s"},
            {"name": "Database", "state": db_state, "detail": f"{db_ms} ms" if db_ms is not None else "query failed"},
            {"name": "Database pool", "state": "ok", "detail": f"{getattr(pool, 'checkedout', lambda: '?')()} in use of {getattr(pool, 'size', lambda: '?')()} (+overflow)"},
            {"name": "Unix socket", "state": sock_state, "detail": sock or "not used in this run mode"},
            {"name": "Tor", "state": (tor or {}).get("state", "unknown"), "detail": "reported by a host script" if tor else "not observable from inside the app; verify with scripts/check_exposure.sh"},
            _federation_health(db, app_state),
            {"name": "Background purge", "state": "ok" if last_purge else "unknown", "detail": f"last run {last_purge.value}" if last_purge else "no run recorded yet (scripts/purge.py)"},
            {"name": "Backups", "state": ("ok" if backup.get("ok") else "failed") if backup else "unknown", "detail": backup.get("at", "no status file") if backup else "no status file"},
        ],
        "error_rate": {"server_errors": m["responses"].get("5xx", 0), "requests": m["requests_since_start"], "percent_5xx": round(100 * m["responses"].get("5xx", 0) / total, 3)},
        "latency_ms": {"p50": m.get("latency_ms_p50"), "p95": m.get("latency_ms_p95")},
        "resources": {**_memory(), "load_average": [round(x, 2) for x in os.getloadavg()]},
        "version": read_status_file(s.status_dir, "release.json") or {"installed": None},
        "checked_at": _iso(utcnow()),
    }


def _history(directory: str, name: str, limit: int = 30) -> list[dict]:
    """Last lines of a JSON-lines history file written by the host scripts (read-only mount)."""
    try:
        path = Path(directory) / name
        if path.stat().st_size > 2_000_000:
            return []
        out = []
        for line in path.read_text().splitlines()[-limit:]:
            try:
                row = json.loads(line)
                if isinstance(row, dict):
                    out.append(row)
            except ValueError:
                continue
        return list(reversed(out))
    except OSError:
        return []


def backups_view(settings) -> dict:
    """What the host's backup scripts last reported. The app cannot start, change or restore backups; it only displays status."""
    return {
        "status": read_status_file(settings.status_dir, "backup.json"), "history": _history(settings.status_dir, "backup-history.jsonl"),
        "schedule": "Set on the host: systemd timers tormail-backup.timer (daily) and tormail-restore-test.timer (weekly). See docs/BACKUP_RESTORE.md.",
        "manage": "Backups run and are restored only from the host shell. This page cannot run them, so an administrator account can never obtain a restore or a decrypted copy.",
        "encryption": "age (public-key). The decryption key is not on this server.",
    }


def releases_view(settings) -> dict:
    return {
        "installed": read_status_file(settings.status_dir, "release.json"), "history": _history(settings.status_dir, "release-history.jsonl"),
        "latest_available": None,
        "latest_note": "The app does not contact GitHub. Check for a newer signed release on the host with scripts/update.sh.",
        "policy": "Only signed tags are installed, fast-forward only, after an encrypted pre-update backup, with a health check and rollback.",
        "migrations": "Applied by Alembic at start; they are not undone by a rollback.",
    }


# ---- federation ------------------------------------------------------------------------------------------------


def federation_view(db: Session, settings, identity) -> dict:
    """Peers with queue counts, and this server's own identity. Never message content, recipients or user names."""
    from sqlalchemy import func

    from app.models import FederationJob, RemoteServer
    counts: dict[tuple[str, str], int] = {}
    for server, status, n in db.execute(select(FederationJob.server, FederationJob.status, func.count()).group_by(FederationJob.server, FederationJob.status)):
        counts[(server, status)] = n
    servers = [{
        "onion": r.onion, "status": r.status, "identity_fingerprint": r.fingerprint, "note": r.note,
        "created_at": r.created_at.isoformat() + "Z", "updated_at": r.updated_at.isoformat() + "Z",
        "queued": counts.get((r.onion, "queued"), 0) + counts.get((r.onion, "sending"), 0),
        "delivered": counts.get((r.onion, "delivered"), 0), "dead": counts.get((r.onion, "dead"), 0),
    } for r in db.scalars(select(RemoteServer).order_by(RemoteServer.created_at))]
    return {
        "enabled": settings.federation_enabled, "onion": settings.federation_onion or None,
        "identity_key": __import__("app.federation.identity", fromlist=["x"]).public_b64(identity.public_raw) if identity else None,
        "identity_fingerprint": identity.fingerprint if identity else None, "servers": servers,
    }


def federation_jobs(db: Session, status: str, limit: int) -> list[dict]:
    from app.models import FederationJob
    q = select(FederationJob).order_by(FederationJob.updated_at.desc()).limit(limit)
    if status:
        q = q.where(FederationJob.status == status)
    return [{"id": str(j.id), "server": j.server, "status": j.status, "attempts": j.attempts, "last_error": j.last_error,
             "next_attempt_at": j.next_attempt_at.isoformat() + "Z", "created_at": j.created_at.isoformat() + "Z"} for j in db.scalars(q)]
