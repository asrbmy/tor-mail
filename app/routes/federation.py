"""Federation endpoints (protocol: docs/FEDERATION.md). Not part of the browser API: no cookies, no CSRF token; every request is
authenticated by the sending server's signature. When federation is off the whole prefix answers 404."""
from __future__ import annotations

import json

import anyio
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from pydantic import ValidationError

from app.federation import inbound, signing, trust

router = APIRouter(prefix="/federation/v1")


def _err(status: int, code: str) -> JSONResponse:
    return JSONResponse({"error": code}, status_code=status)


async def _signed_post(request: Request, handle) -> Response:
    """Shared by the POST endpoints: authenticate the sending server, stop replays, parse, hand to `handle(db, sender, body)`,
    and sign the answer when it is a success. `handle` returns the results dict or raises."""
    st = request.app.state
    settings = st.settings
    if not settings.federation_enabled or st.federation_identity is None:
        return _err(404, "not_found")
    body = await request.body()
    path = request.url.path

    def work() -> tuple[int, dict, str | None, str | None]:
        with st.session_factory() as db:
            try:
                v = signing.verify_request(dict(request.headers), "POST", path, body, settings.federation_onion,
                                           lambda onion: trust.pinned_key_for(db, onion))
            except signing.SignatureError as e:
                return (401 if e.code != "malformed" else 400), {"error": e.code}, None, None
            if not trust.remember_request(db, v.sender, v.request_id):
                db.rollback()
                return 409, {"error": "replay"}, None, None
            db.commit()
            try:
                results = handle(db, settings, v.sender, body)
            except ValidationError:
                return 422, {"error": "invalid"}, v.sender, v.request_id
            except inbound.RateLimited:
                return 429, {"error": "rate_limited"}, v.sender, v.request_id
            except inbound.MissingBlob:
                return 409, {"error": "missing_blob"}, v.sender, v.request_id
            except ValueError:
                return 422, {"error": "invalid"}, v.sender, v.request_id
            except Exception as e:  # noqa: BLE001 - mailbox/chat validation errors carry a fixed code only
                if type(e).__name__ in ("InvalidMessage", "Invalid"):
                    return 422, {"error": "invalid"}, v.sender, v.request_id
                raise
            return 200, {"results": results}, v.sender, v.request_id

    status, payload, requester, rid = await anyio.to_thread.run_sync(work)
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    headers = {}
    if status == 200 and requester and rid:       # only acknowledgments are signed: they are what a sender relies on
        headers = signing.sign_response(st.federation_identity, settings.federation_onion, requester, rid, status, data)
    return Response(content=data, status_code=status, media_type="application/json", headers=headers)


@router.post("/rotation")
async def rotation(request: Request) -> Response:
    """A peer announces its new key. Not signed like other requests (see federation/rotation.py): the statement authenticates itself
    against the key we have pinned."""
    from app.federation import rotation as rot
    st = request.app.state
    if not st.settings.federation_enabled or st.federation_identity is None:
        return _err(404, "not_found")
    body = await request.body()

    def work() -> bool:
        with st.session_factory() as db:
            return rot.receive(db, st.settings, body)

    ok = await anyio.to_thread.run_sync(work)
    return JSONResponse({"result": "accepted"} if ok else {"error": "refused"}, status_code=200 if ok else 422)


@router.post("/deliver")
async def deliver(request: Request) -> Response:
    return await _signed_post(request, lambda db, settings, sender, body: inbound.receive(db, settings, sender, inbound.Delivery.model_validate_json(body)))


@router.post("/chat")
async def chat(request: Request) -> Response:
    """One chat message from a trusted server for one of our users. Wakes that user's open chat connections."""
    from app.routes.chats import wake_users

    def handle(db, settings, sender, body):
        return inbound.receive_chat(db, settings, sender, inbound.ChatDelivery.model_validate_json(body),
                                    wake=lambda ids: wake_users(request.app, ids))
    return await _signed_post(request, handle)


@router.post("/blobs/{blob_id}")
async def blob(blob_id: str, request: Request) -> Response:
    """One encrypted attachment (raw OpenPGP bytes), staged until the chat message that references it arrives."""
    return await _signed_post(request, lambda db, settings, sender, body: {"stored": inbound.store_blob(db, settings, sender, blob_id, body)})


@router.get("/users/{username}/key")
async def user_key(username: str, request: Request) -> Response:
    """A trusted server asks for one of our users' public keys. Unknown, suspended and keyless users all answer 404."""
    st = request.app.state
    settings = st.settings
    if not settings.federation_enabled or st.federation_identity is None:
        return _err(404, "not_found")
    path = request.url.path

    def work() -> tuple[int, dict, str | None, str | None]:
        from sqlalchemy import select

        from app.models import User
        from app.security import ratelimit
        from app.services import keys as keys_svc
        with st.session_factory() as db:
            try:
                v = signing.verify_request(dict(request.headers), "GET", path, b"", settings.federation_onion,
                                           lambda onion: trust.pinned_key_for(db, onion))
            except signing.SignatureError as e:
                return (401 if e.code != "malformed" else 400), {"error": e.code}, None, None
            if not trust.remember_request(db, v.sender, v.request_id):
                db.rollback()
                return 409, {"error": "replay"}, None, None
            if not ratelimit.hit(db, f"fed:in:keys:{v.sender}", settings.federation_in_per_hour, 3600):
                db.commit()
                return 429, {"error": "rate_limited"}, v.sender, v.request_id
            db.commit()
            user = db.scalar(select(User).where(User.username == username.lower(), User.suspended_at.is_(None)))
            key = keys_svc.active_key(db, user.id) if user else None
            if key is None:
                return 404, {"error": "unknown"}, v.sender, v.request_id
            return 200, {"username": user.username, "public_key": key.public_key_armored, "fingerprint": key.fingerprint}, v.sender, v.request_id

    status, payload, requester, rid = await anyio.to_thread.run_sync(work)
    data = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    headers = {}
    if status == 200 and requester and rid:
        headers = signing.sign_response(st.federation_identity, settings.federation_onion, requester, rid, status, data)
    return Response(content=data, status_code=status, media_type="application/json", headers=headers)
