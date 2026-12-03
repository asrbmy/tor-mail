"""Delivery state of messages sent to other servers, for the sender's own view. States, in plain terms:
queued (waiting for the first attempt), retrying (the other server was not reachable yet), delivered (the other server confirmed it
stored the message for that user; this says nothing about being read), not_accepted (the other server answered but has no such user or
the user has no key), failed (gave up after the retry limit). Only the sending server has jobs, so only the sender ever sees these."""
from __future__ import annotations

import json
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import FederationJob


def _states(job: FederationJob) -> dict[str, str]:
    names = json.loads(job.recipients)
    if job.status == "delivered":
        res = json.loads(job.results or "{}")
        return {n: "delivered" if res.get(n) == "accepted" else "not_accepted" for n in names}
    state = "failed" if job.status == "dead" else "retrying" if job.attempts > 0 else "queued"
    return {n: state for n in names}


def for_mail(db: Session, message_ids: list[uuid.UUID]) -> dict[uuid.UUID, list[dict]]:
    out: dict[uuid.UUID, list[dict]] = {}
    if not message_ids:
        return out
    for job in db.scalars(select(FederationJob).where(FederationJob.message_id.in_(message_ids)).order_by(FederationJob.created_at)):
        for name, state in _states(job).items():
            out.setdefault(job.message_id, []).append({"address": f"{name}@{job.server}", "state": state})
    return out


def for_chat(db: Session, chat_message_ids: list[uuid.UUID]) -> dict[uuid.UUID, str]:
    out: dict[uuid.UUID, str] = {}
    if not chat_message_ids:
        return out
    for job in db.scalars(select(FederationJob).where(FederationJob.chat_message_id.in_(chat_message_ids))):
        out[job.chat_message_id] = next(iter(_states(job).values()), "queued")
    return out
