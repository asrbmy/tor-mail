"""Application factory."""
from __future__ import annotations

import logging
import re
import secrets
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

import anyio
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from app.config import Settings, get_settings
from app.database import make_engine
from app.metrics import Metrics, MetricsMiddleware
from app.routes import account, admin, auth, chats, federation, health, keys, mailbox, pages
from app.services import admin as admin_svc
from app.security.headers import STATIC_HEADERS, BodySizeLimitMiddleware, SecurityHeadersMiddleware, StaticOnlyGzip
from app.services.bus import ChatBus
from app.security.passwords import AuthBusy, PasswordService

log = logging.getLogger("tormail")

BASE_DIR = Path(__file__).parent


def _federation_worker(app_: FastAPI, stop: threading.Event) -> None:
    """Background delivery loop. Runs only when federation is enabled; one failing cycle never stops it."""
    from app.federation import outbox, rotation
    st = app_.state
    while not stop.wait(st.settings.federation_worker_interval_seconds):
        try:
            outbox.run_cycle(st.session_factory, st.settings, st.federation_identity, st.federation_transport)
            rotation.run_due(st.session_factory, st.settings, st.federation_transport)
        except Exception:  # noqa: BLE001
            log.error("event=federation_cycle_error")


def _scheduled_worker(app_: FastAPI, stop: threading.Event) -> None:
    """Sends scheduled mail that has come due. One failing cycle never stops it."""
    from app.routes import chats as chats_routes
    from app.services import scheduled
    st = app_.state
    while not stop.wait(st.settings.scheduled_interval_seconds):
        try:
            scheduled.run_due(st.session_factory, st.settings)
            scheduled.run_due_chat(st.session_factory, st.settings, notify=lambda ids: chats_routes.wake_users(app_, ids))
        except Exception:  # noqa: BLE001
            log.error("event=scheduled_cycle_error")


def _load_federation_identity(settings: Settings):
    if not settings.federation_enabled:
        return None
    from app.federation.address import normalize_onion
    from app.federation.identity import ServerIdentity
    normalize_onion(settings.federation_onion)          # refuses to start with a missing or invalid own address
    return ServerIdentity.load(settings.federation_key_path)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    # No interactive docs or OpenAPI schema exposed in production.
    docs_enabled = settings.env != "production"
    @asynccontextmanager
    async def lifespan(app_: FastAPI):
        stop_worker = threading.Event()
        worker = None
        if app_.state.federation_identity is not None:
            worker = threading.Thread(target=_federation_worker, args=(app_, stop_worker), name="federation-worker", daemon=True)
            worker.start()
            app_.state.federation_worker = worker
        sched_worker = threading.Thread(target=_scheduled_worker, args=(app_, stop_worker), name="scheduled-worker", daemon=True)
        sched_worker.start()
        yield
        stop_worker.set()
        sched_worker.join(timeout=5)
        if worker is not None:
            worker.join(timeout=5)
        if app_.state.federation_transport is not None:
            app_.state.federation_transport.close()
        # Graceful shutdown: tell readiness probes, release every long-poll request so connections close cleanly, close the pool.
        app_.state.shutting_down = True
        for events in list(app_.state.chat_waiters.values()):
            for ev in list(events):
                ev.set()
        app_.state.chat_bus.stop()
        app_.state.engine.dispose()

    app = FastAPI(
        lifespan=lifespan,
        title="Tor-Mail",
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    app.state.settings = settings
    app.state.engine = make_engine(settings.database_url, settings)
    app.state.shutting_down = False
    app.state.federation_identity = _load_federation_identity(settings)
    app.state.federation_transport = None
    app.state.federation_worker = None
    if app.state.federation_identity is not None:
        from app.federation.transport import TorTransport
        app.state.federation_transport = TorTransport(settings.federation_socks_proxy, settings.federation_request_timeout_seconds)
    app.state.started_at = time.time()
    app.state.metrics = Metrics()
    last_event: dict[str, float] = {}
    app.state.session_factory = sessionmaker(app.state.engine, expire_on_commit=False)
    # Outside production an unset key is replaced by a random per-process one (production refuses to start without it).
    app.state.secret = settings.secret_key.encode() if settings.secret_key else secrets.token_bytes(32)
    app.state.passwords = PasswordService(settings)
    app.state.chat_waiters = {}   # user id -> events of open long-poll requests (in-process wake-ups)
    app.state.chat_bus = ChatBus(settings.database_direct_url or settings.database_url, app.state.session_factory, app.state.chat_waiters)   # cross-process wake-ups on PostgreSQL

    if not settings.cookie_secure:
        log.warning("event=insecure_config detail=cookie_secure_disabled")

    @app.exception_handler(RequestValidationError)
    async def _validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Never echo submitted values back: they can contain passwords.
        errors = [{"loc": [str(p) for p in e["loc"]], "msg": e["msg"]} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

    def note_error(kind: str, exc: Exception) -> None:
        """Puts at most one line a minute per kind into the operator's event list (class name only)."""
        if time.monotonic() - last_event.get(kind, -1e9) < 60:
            return
        last_event[kind] = time.monotonic()
        try:
            with app.state.session_factory() as db:
                admin_svc.record(db, kind, type(exc).__name__)
                db.commit()
        except Exception:  # noqa: BLE001 - the database may be the thing that is down
            log.warning("event=error_record_failed")

    @app.exception_handler(AuthBusy)
    async def _auth_busy(_: Request, __: AuthBusy) -> JSONResponse:
        return JSONResponse({"detail": "The service is busy. Try again in a few seconds."}, status_code=503, headers={"Retry-After": "5"})

    @app.exception_handler(SQLAlchemyError)
    async def _database_error(_: Request, exc: SQLAlchemyError) -> JSONResponse:
        note_error("database_error", exc)
        # A database outage or timeout is answered with 503 and a retry hint instead of a crash. Only the exception class is logged.
        log.error("event=database_error kind=%s", type(exc).__name__)
        return JSONResponse({"detail": "The service is temporarily unavailable. Try again shortly."}, status_code=503,
                            headers={"Retry-After": "5"})

    @app.exception_handler(Exception)
    async def _unexpected_error(_: Request, exc: Exception) -> JSONResponse:
        note_error("server_error", exc)
        log.error("event=unhandled_error kind=%s", type(exc).__name__)       # never the message or traceback: they can hold user data
        return JSONResponse({"detail": "Internal error"}, status_code=500, headers={k.decode(): v.decode() for k, v in STATIC_HEADERS.items()})

    app.add_middleware(StaticOnlyGzip)
    async def rate_limited() -> None:
        """One folded event row per minute (the record() fold adds a count). Runs off the event loop; a database failure is ignored."""
        def write() -> None:
            try:
                with app.state.session_factory() as db:
                    admin_svc.record(db, "rate_limited", "")
                    db.commit()
            except Exception:  # noqa: BLE001
                log.warning("event=error_record_failed")
        await anyio.to_thread.run_sync(write)

    app.add_middleware(MetricsMiddleware, metrics=app.state.metrics, on_rate_limited=rate_limited)
    blob_path = re.compile(r"^/api/chats/[0-9a-fA-F-]{36}/blobs$")
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_bytes,
                       overrides=[(blob_path, settings.chat_max_blob_bytes + 1024),
                                  (re.compile(r"^/federation/v1/blobs/[0-9a-fA-F-]{36}$"), settings.chat_max_blob_bytes + 1024)])
    app.add_middleware(SecurityHeadersMiddleware)

    app.include_router(health.router)
    app.include_router(auth.router)
    app.include_router(account.router)
    app.include_router(mailbox.router)
    app.include_router(keys.router)
    app.include_router(chats.router)
    app.include_router(admin.router)
    app.include_router(federation.router)
    app.include_router(pages.router)
    app.state.assets = pages.asset_manifest()   # static files are fixed for the life of the process
    app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
    return app


def factory() -> FastAPI:
    """Entry point for `uvicorn app.main:factory --factory`."""
    return create_app()
