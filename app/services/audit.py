"""Administrative audit log: append-only and hash-chained. Holds who did what to which account and whether it worked.
Never message content, never keys, never passwords."""
from __future__ import annotations

import hashlib
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import AuditHead, AuditLog, utcnow

GENESIS = "0" * 64
ACTIONS = {
    "admin_login", "admin_login_failed", "denied", "account_suspend", "account_unsuspend", "account_delete", "sessions_revoke",
    "setting_change", "role_grant", "role_remove", "mfa_enable", "mfa_disable", "mfa_seal", "backup_status_seen", "release_status_seen",
    "fed_server_add", "fed_server_approve", "fed_server_block", "fed_server_revoke", "fed_key_change", "fed_key_rotate", "fed_rotation_queue", "fed_job_retry", "fed_job_purge",
}


def _hash(prev: str, created: datetime, actor: str, role: str, action: str, target: str, result: str, meta: str) -> str:
    material = "\x1f".join([prev, created.isoformat(), actor, role, action, target, result, meta])
    return hashlib.sha256(material.encode()).hexdigest()


def _head(db: Session) -> AuditHead:
    head = db.scalar(select(AuditHead).where(AuditHead.id == 1).with_for_update())
    if head is None:
        try:
            with db.begin_nested():
                db.add(AuditHead(id=1, row_hash=GENESIS))
                db.flush()
        except IntegrityError:
            pass
        head = db.scalar(select(AuditHead).where(AuditHead.id == 1).with_for_update())
    return head


def write(db: Session, actor: str, role: str, action: str, target: str = "", result: str = "ok", meta: str = "",
          now: datetime | None = None) -> None:
    """Appends one entry. The caller commits (so an action and its audit entry succeed or fail together)."""
    if action not in ACTIONS:
        raise ValueError(f"unknown audit action: {action}")
    if result not in ("ok", "denied", "failed"):
        raise ValueError("bad result")
    created = (now or utcnow()).replace(tzinfo=None)
    actor, role, target, meta = actor[:64], role[:16], target[:64], meta[:200]
    head = _head(db)
    digest = _hash(head.row_hash, created, actor, role, action, target, result, meta)
    db.add(AuditLog(created_at=created, actor=actor, actor_role=role, action=action, target=target, result=result, meta=meta,
                    prev_hash=head.row_hash, row_hash=digest))
    head.row_hash = digest
    db.flush()


def verify(db: Session) -> dict:
    """Re-computes the chain. Detects an edited row, a removed row in the middle, a reordered row, and removal of the newest
    rows. Removal of the oldest rows (normal retention) is allowed."""
    rows = db.scalars(select(AuditLog).order_by(AuditLog.seq)).all()
    prev = None
    for r in rows:
        if prev is not None and r.prev_hash != prev:
            return {"ok": False, "rows": len(rows), "first_bad_seq": r.seq, "reason": "chain broken (a row is missing or was changed)"}
        if _hash(r.prev_hash, r.created_at, r.actor, r.actor_role, r.action, r.target, r.result, r.meta) != r.row_hash:
            return {"ok": False, "rows": len(rows), "first_bad_seq": r.seq, "reason": "row content does not match its hash"}
        prev = r.row_hash
    head = db.get(AuditHead, 1)
    if rows and (head is None or head.row_hash != rows[-1].row_hash):
        return {"ok": False, "rows": len(rows), "first_bad_seq": rows[-1].seq, "reason": "newest rows were removed"}
    return {"ok": True, "rows": len(rows), "head": head.row_hash if head else GENESIS}


def entries(db: Session, limit: int = 100, offset: int = 0, action: str = "", actor: str = "", target: str = "") -> dict:
    stmt = select(AuditLog).order_by(AuditLog.seq.desc())
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor:
        stmt = stmt.where(AuditLog.actor == actor.lower())
    if target:
        stmt = stmt.where(AuditLog.target == target.lower())
    rows = db.scalars(stmt.limit(limit + 1).offset(offset)).all()
    return {"items": [{"seq": r.seq, "at": r.created_at.isoformat(), "actor": r.actor, "role": r.actor_role, "action": r.action,
                       "target": r.target, "result": r.result, "meta": r.meta} for r in rows[:limit]], "has_more": len(rows) > limit}
