import pytest

from app.config import ConfigError, Settings
from app.database import make_engine

PG = "postgresql+psycopg://u:p@pgbouncer:6432/tormail"


def test_pgbouncer_mode_requires_a_direct_url():
    with pytest.raises(ConfigError, match="DIRECT_URL"):
        Settings(_env_file=None, database_url=PG, db_pgbouncer=True)
    Settings(_env_file=None, database_url=PG, db_pgbouncer=True, database_direct_url="postgresql+psycopg://u:p@db:5432/tormail")
    Settings(_env_file=None, database_url="sqlite:///x.db", db_pgbouncer=True)          # SQLite has no pooler: nothing to require


def test_pgbouncer_mode_turns_off_prepared_statements_and_startup_options():
    direct = "postgresql+psycopg://u:p@db:5432/tormail"
    normal = make_engine(PG, Settings(_env_file=None, database_url=PG))
    pooled = make_engine(PG, Settings(_env_file=None, database_url=PG, db_pgbouncer=True, database_direct_url=direct))
    n_args, p_args = _connect_args(normal), _connect_args(pooled)
    assert "options" in n_args and "prepare_threshold" not in n_args
    assert p_args.get("prepare_threshold", "absent") is None and "options" not in p_args


def _connect_args(engine):
    captured = {}
    import psycopg

    real = psycopg.connect

    def fake(*a, **k):
        captured.update(k)
        raise RuntimeError("stop")
    psycopg.connect = fake
    try:
        with pytest.raises(Exception):
            engine.connect()
    finally:
        psycopg.connect = real
    return captured

