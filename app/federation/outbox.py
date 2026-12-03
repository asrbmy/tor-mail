"""Durable outbound delivery. Jobs live in the database, so a restart or an offline peer loses nothing. A job is `delivered` only
after the peer's *signed* acknowledgment verifies. Failures back off exponentially and are bounded: after `federation_max_attempts`
the job is `dead` (kept for the operator to see). Each remote server is handled independently, so a slow or dead peer delays only
its own jobs."""
from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.federation import signing, trust
from app.federation.identity import ServerIdentity
from app.federation.transport import TorTransport, TransportError
from app.models import ChatBlob, ChatMessage, FederationJob, Message, RemoteServer, User
from app.models.base import utcnow

log = logging.getLogger("tormail.federation")
PATH_DELIVER = "/federation/v1/deliver"
PATH_CHAT = "/federation/v1/chat"
PERMANENT_STATUSES = {400, 404, 413, 422}      # the peer understood and refused: retrying the same bytes cannot help
STUCK_AFTER = timedelta(minutes=10)


def backoff_seconds(settings: Settings, attempts: int) -> int:
    return min(settings.federation_backoff_base_seconds * (2 ** max(0, attempts - 1)), settings.federation_backoff_cap_seconds)


def build_body(msg: Message, job: FederationJob, sender_name: str) -> bytes:
    return json.dumps({"v": 1, "message_id": str(msg.id), "sender": sender_name, "recipients": json.loads(job.recipients),
                       "ciphertext": msg.ciphertext.decode()}, separators=(",", ":")).encode()


def build_chat_body(cm: ChatMessage, job: FederationJob, sender_name: str, blob_ids: list[str] | None = None) -> bytes:
    """`message_id` is the sender's own client id (stable across retries). `ttl` lets the other side expire its copy on the same
    schedule; it is advisory: the receiving server applies its own limits."""
    remaining = None
    if cm.expires_at is not None:
        remaining = max(1, int((cm.expires_at - cm.created_at).total_seconds()))
    return json.dumps({"v": 1, "message_id": cm.client_id or str(cm.id), "sender": sender_name, "recipient": json.loads(job.recipients)[0],
                       "ciphertext": cm.ciphertext.decode(), "ttl": remaining, "blobs": blob_ids or []}, separators=(",", ":")).encode()


def _fail(job: FederationJob, settings: Settings, code: str, now: datetime, permanent: bool = False) -> None:
    job.last_error, job.updated_at = code, now
    if permanent or job.attempts >= settings.federation_max_attempts:
        job.status = "dead"
    else:
        job.status, job.next_attempt_at = "queued", now + timedelta(seconds=backoff_seconds(settings, job.attempts))


def _upload_blob(db: Session, settings: Settings, ident: ServerIdentity, transport: TorTransport, job: FederationJob, blob: ChatBlob) -> str | None:
    """Returns None when the peer stored the attachment (and said so with a valid signature), else a fixed error code."""
    path = f"/federation/v1/blobs/{blob.id}"
    headers = signing.sign_request(ident, settings.federation_onion, job.server, "POST", path, blob.data)
    try:
        resp = transport.post(job.server, path, headers, blob.data, content_type="application/octet-stream")
    except TransportError as e:
        return e.code
    pinned = trust.pinned_key_for(db, job.server)
    if resp.status in PERMANENT_STATUSES:
        return f"refused_{resp.status}"
    if resp.status != 200:
        return f"http_{resp.status}"
    if pinned is None or not signing.verify_response(resp.headers, job.server, settings.federation_onion, headers[signing.H_ID], 200, resp.body, pinned):
        return "bad_ack"
    return None


def requeue_stuck(db: Session, now: datetime | None = None) -> int:
    """A worker that died mid-send leaves `sending` rows; they go back to the queue."""
    now = now or utcnow()
    res = db.execute(update(FederationJob).where(FederationJob.status == "sending", FederationJob.updated_at < now - STUCK_AFTER)
                     .values(status="queued", next_attempt_at=now))
    db.commit()
    return res.rowcount or 0


def claim_due(db: Session, settings: Settings, now: datetime | None = None, per_server: int = 20) -> dict[str, list]:
    """Mark due jobs `sending` (counting the attempt) and return their ids grouped by server. The claim is committed before any
    network call, so two workers cannot send the same job."""
    now = now or utcnow()
    rows = db.scalars(select(FederationJob).where(FederationJob.status == "queued", FederationJob.next_attempt_at <= now)
                      .order_by(FederationJob.next_attempt_at).limit(500).with_for_update(skip_locked=True)).all()
    groups: dict[str, list] = {}
    for job in rows:
        if len(groups.setdefault(job.server, [])) >= per_server:
            continue
        job.status, job.attempts, job.updated_at = "sending", job.attempts + 1, now
        groups[job.server].append(job.id)
    db.commit()
    return groups


def deliver_one(db: Session, settings: Settings, ident: ServerIdentity, transport: TorTransport, job_id, now: datetime | None = None) -> bool:
    """Returns False when the peer could not be reached (the caller then stops sending to it this cycle)."""
    now = now or utcnow()
    job = db.get(FederationJob, job_id)
    if job is None or job.status != "sending":
        return True
    peer = db.scalar(select(RemoteServer).where(RemoteServer.onion == job.server))
    chat_msg = db.get(ChatMessage, job.chat_message_id) if job.chat_message_id else None
    msg = db.get(Message, job.message_id) if job.message_id else None
    content = chat_msg if job.chat_message_id else msg
    if peer is None or peer.status != "trusted" or content is None:
        _fail(job, settings, "not_trusted", now, permanent=peer is None or content is None)      # trust may be restored, so keep retrying within limits
        db.commit()
        return True
    if chat_msg is not None and chat_msg.ciphertext is None:                                 # deleted by its sender before it was delivered
        _fail(job, settings, "deleted", now, permanent=True)
        db.commit()
        return True
    sender = db.get(User, content.sender_id) if content.sender_id else None
    if sender is None:
        _fail(job, settings, "sender_gone", now, permanent=True)
        db.commit()
        return True
    blob_ids: list[str] = []
    if chat_msg is not None:
        # Attachments first (each is its own request, idempotent on the receiving side); the message goes only after all are stored.
        for blob in db.scalars(select(ChatBlob).where(ChatBlob.message_id == chat_msg.id).order_by(ChatBlob.created_at)).all():
            blob_ids.append(str(blob.id))
            code = _upload_blob(db, settings, ident, transport, job, blob)
            if code is not None:
                _fail(job, settings, code, now, permanent=code.startswith("refused_"))
                db.commit()
                return code not in ("unreachable", "timeout")
    path = PATH_CHAT if chat_msg is not None else PATH_DELIVER
    body = build_chat_body(chat_msg, job, sender.username, blob_ids) if chat_msg is not None else build_body(msg, job, sender.username)
    headers = signing.sign_request(ident, settings.federation_onion, job.server, "POST", path, body)
    try:
        resp = transport.post(job.server, path, headers, body)
    except TransportError as e:
        _fail(job, settings, e.code, now)
        db.commit()
        return False
    pinned = trust.pinned_key_for(db, job.server)
    if resp.status in PERMANENT_STATUSES:
        _fail(job, settings, f"refused_{resp.status}", now, permanent=True)
    elif resp.status != 200:
        _fail(job, settings, f"http_{resp.status}", now)
    elif pinned is None or not signing.verify_response(resp.headers, job.server, settings.federation_onion, headers[signing.H_ID],
                                                       resp.status, resp.body, pinned):
        _fail(job, settings, "bad_ack", now)          # an unsigned or wrongly signed answer is never a delivery confirmation
    else:
        try:
            results = json.loads(resp.body)["results"]
            wanted = set(json.loads(job.recipients))
            if not isinstance(results, dict) or set(results) != wanted or not all(isinstance(v, str) and len(v) <= 16 for v in results.values()):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            _fail(job, settings, "bad_ack", now)
        else:
            job.status, job.results, job.last_error, job.updated_at = "delivered", json.dumps(results, sort_keys=True), "", now
    db.commit()
    return True


def release(db: Session, settings: Settings, ids: list, now: datetime) -> None:
    """Jobs not tried because the peer just failed: back to the queue without counting an attempt."""
    for jid in ids:
        job = db.get(FederationJob, jid)
        if job is not None and job.status == "sending":
            job.status, job.attempts, job.updated_at = "queued", max(0, job.attempts - 1), now
            job.next_attempt_at = now + timedelta(seconds=backoff_seconds(settings, job.attempts + 1))
    db.commit()


def run_cycle(factory: sessionmaker, settings: Settings, ident: ServerIdentity, transport: TorTransport, now: datetime | None = None) -> int:
    """One pass: requeue stuck jobs, claim due jobs, deliver each server's batch in its own thread. Returns jobs attempted."""
    with factory() as db:
        requeue_stuck(db, now)
        groups = claim_due(db, settings, now)

    def run_server(ids: list) -> None:
        # One server's jobs run in order within one thread; different servers run in parallel.
        with factory() as db:
            for n, jid in enumerate(ids):
                try:
                    reachable = deliver_one(db, settings, ident, transport, jid, now)
                except Exception:  # noqa: BLE001 - one bad job must not stop the batch; only the class is logged
                    db.rollback()
                    log.error("event=federation_job_error")
                    reachable = True
                if not reachable:                      # peer is down: do not spend a timeout per queued job
                    release(db, settings, ids[n + 1:], now or utcnow())
                    break

    if groups:
        with ThreadPoolExecutor(max_workers=settings.federation_worker_threads) as pool:
            list(pool.map(run_server, groups.values()))
    return sum(len(v) for v in groups.values())


def retry_dead(db: Session, server: str | None = None, now: datetime | None = None) -> int:
    """Operator action: give `dead` jobs a fresh set of attempts (after fixing trust or the peer)."""
    now = now or utcnow()
    q = update(FederationJob).where(FederationJob.status == "dead")
    if server:
        q = q.where(FederationJob.server == server)
    n = db.execute(q.values(status="queued", attempts=0, next_attempt_at=now, last_error="", updated_at=now)).rowcount or 0
    db.commit()
    return n


def purge_dead(db: Session, server: str | None = None) -> int:
    """Operator action: forget undeliverable jobs. The local copy of the message stays; it simply will not be sent."""
    from sqlalchemy import delete
    q = delete(FederationJob).where(FederationJob.status == "dead")
    if server:
        q = q.where(FederationJob.server == server)
    n = db.execute(q).rowcount or 0
    db.commit()
    return n
