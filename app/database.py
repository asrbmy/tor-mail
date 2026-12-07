from __future__ import annotations

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.pool import StaticPool


def make_engine(url: str, settings=None) -> Engine:
    """`pool_pre_ping` drops dead connections (a restarted database is picked up without restarting the app).
    PostgreSQL gets a bounded pool, a connect timeout and a statement timeout so one slow query cannot hold the service."""
    kwargs: dict = {"pool_pre_ping": True, "pool_recycle": 1800}
    is_sqlite = url.startswith("sqlite")
    if not is_sqlite and settings is not None:
        kwargs.update(pool_size=settings.db_pool_size, max_overflow=settings.db_max_overflow, pool_timeout=settings.db_pool_timeout_seconds)
        if url.startswith(("postgresql", "postgres")):
            kwargs["connect_args"] = {"connect_timeout": settings.db_connect_timeout_seconds,
                                      "options": f"-c statement_timeout={settings.db_statement_timeout_ms}"}
            if settings.db_pgbouncer:
                # Transaction pooling: no per-connection prepared statements, and no startup `options` (PgBouncer would refuse them).
                # The statement timeout must then be set on the database role: see docs/PGBOUNCER.md.
                kwargs["connect_args"] = {"connect_timeout": settings.db_connect_timeout_seconds, "prepare_threshold": None}
    if is_sqlite:
        kwargs = {"connect_args": {"check_same_thread": False}}
        if url in ("sqlite://", "sqlite:///:memory:"):
            kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)
    if is_sqlite:

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _record):  # SQLite ignores foreign keys unless asked
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

    return engine
