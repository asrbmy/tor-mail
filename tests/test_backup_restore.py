"""Backup and restore on a real PostgreSQL server (skipped on SQLite or when pg_dump/age are missing).

Run with TORMAIL_TEST_DATABASE_URL=postgresql+psycopg://user:pw@host:port/db (the role must be allowed to create databases)."""
import json
import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from sqlalchemy import create_engine, text

from tests.test_chat import P, direct, say  # noqa: F401
from tests.test_chat import trio  # noqa: F401  (fixture)

URL = os.environ.get("TORMAIL_TEST_DATABASE_URL", "")
ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    not URL.startswith("postgresql") or not all(shutil.which(x) for x in ("pg_dump", "pg_restore", "psql", "age", "age-keygen")),
    reason="needs PostgreSQL (TORMAIL_TEST_DATABASE_URL) plus pg_dump, pg_restore, psql, age",
)


def dsn(db: str | None = None) -> str:
    u = urlsplit(URL)
    host = f"{u.hostname}:{u.port}" if u.port else u.hostname
    return f"postgresql://{u.username}@{host}/{db or u.path.lstrip('/')}"


ENV = {**os.environ, "PGPASSWORD": urlsplit(URL).password or ""}


def run(cmd, **extra):
    return subprocess.run(cmd, cwd=ROOT, env={**ENV, **extra}, capture_output=True, text=True)


@pytest.fixture
def agekey(tmp_path):
    ident = tmp_path / "age-key.txt"
    out = subprocess.run(["age-keygen", "-o", str(ident)], capture_output=True, text=True)
    recipient = [w for w in (out.stderr + out.stdout).split() if w.startswith("age1")][0]
    return ident, recipient


def test_encrypted_backup_restores_into_a_separate_database_and_the_app_works_on_it(app, trio, tmp_path, agekey):
    a, b, _ = trio
    chat = direct(a, b)
    say(a, chat, "payload-that-the-server-only-sees-as-ciphertext")
    ident, recipient = agekey
    # the test database is built with create_all; a real deployment is migrated, so record the schema version as Alembic would
    stamped = run(["python", "-m", "alembic", "stamp", "head"], TORMAIL_DATABASE_URL=URL)
    assert stamped.returncode == 0, stamped.stderr
    backups, status = tmp_path / "backups", tmp_path / "status"

    r = run(["scripts/backup.sh"], AGE_RECIPIENT=recipient, BACKUP_DIR=str(backups), STATUS_DIR=str(status), PG_DSN=dsn())
    assert r.returncode == 0, r.stderr
    files = list(backups.glob("tormail-*.dump.age"))
    assert len(files) == 1 and oct(files[0].stat().st_mode & 0o777) == "0o600" and oct(backups.stat().st_mode & 0o777) == "0o700"
    blob = files[0].read_bytes()
    assert blob.startswith(b"age-encryption.org/v1")
    for secret in (b"alice", b"bobby", b"PGDMP", b"users", b"payload-that"):          # nothing readable, not even the dump header
        assert secret not in blob
    meta = json.loads((status / "backup.json").read_text())
    assert meta["ok"] is True and meta["encrypted"] is True and meta["bytes"] == len(blob) and meta["restore_verified_at"] is None

    # tampering is detected before restore
    bad = tmp_path / "tampered"; bad.mkdir()
    shutil.copy(files[0], bad / files[0].name); shutil.copy(str(files[0]) + ".sha256", bad / (files[0].name + ".sha256"))
    with open(bad / files[0].name, "ab") as f:
        f.write(b"x")
    assert run(["scripts/restore.sh", str(bad / files[0].name), dsn("postgres")], AGE_IDENTITY=str(ident)).returncode == 1

    # wrong key cannot open it
    other = tmp_path / "other.txt"; subprocess.run(["age-keygen", "-o", str(other)], capture_output=True)
    verify = run(["scripts/verify_restore.sh"], BACKUP_DIR=str(backups), AGE_IDENTITY=str(other), SCRATCH_ADMIN_DSN=dsn("postgres"))
    assert verify.returncode != 0

    # real restore test in a scratch database, compared with the live one, then dropped
    verify = run(["scripts/verify_restore.sh"], BACKUP_DIR=str(backups), AGE_IDENTITY=str(ident), SCRATCH_ADMIN_DSN=dsn("postgres"),
                 SOURCE_DSN=dsn(), STATUS_DIR=str(status))
    assert verify.returncode == 0, verify.stderr + verify.stdout
    assert "event=restore_test_ok" in verify.stdout and "table=chat_messages live=1 restored=1" in verify.stdout
    left = run(["psql", dsn("postgres"), "-Atc", "select datname from pg_database where datname like 'tormail_restore_check_%'"])
    assert left.stdout.strip() == ""

    # restore for real into an empty database and use it: the accounts and the stored ciphertext are intact
    target = "tormail_restored_for_test"
    run(["psql", dsn("postgres"), "-qc", f"drop database if exists {target}"])
    assert run(["psql", dsn("postgres"), "-qc", f"create database {target}"]).returncode == 0
    try:
        done = run(["scripts/restore.sh", str(files[0]), dsn(target)], AGE_IDENTITY=str(ident))
        assert done.returncode == 0 and "accounts=3" in done.stdout, done.stderr + done.stdout
        eng = create_engine(URL.rsplit("/", 1)[0] + "/" + target)
        with eng.connect() as c:
            assert c.execute(text("select count(*) from chat_messages")).scalar() == 1
            assert c.execute(text("select count(*) from users where password_hash like '$argon2id$%'")).scalar() == 3
        eng.dispose()
        # refuses to overwrite a database that already has data
        again = run(["scripts/restore.sh", str(files[0]), dsn(target)], AGE_IDENTITY=str(ident))
        assert again.returncode == 1 and "target_not_empty" in again.stderr
    finally:
        run(["psql", dsn("postgres"), "-qc", f"drop database if exists {target}"])

    # the next backup records that the restore test passed
    run(["scripts/backup.sh"], AGE_RECIPIENT=recipient, BACKUP_DIR=str(backups), STATUS_DIR=str(status), PG_DSN=dsn(), BACKUP_KEEP="1")
    assert json.loads((status / "backup.json").read_text())["restore_verified_at"] is not None
    assert len(list(backups.glob("tormail-*.dump.age"))) == 1                    # retention removed the older one


@pytest.fixture(autouse=True)
def _drop_version_table():
    yield
    run(["psql", dsn(), "-qc", "drop table if exists alembic_version"])


def test_backup_refuses_to_write_an_unencrypted_file(tmp_path):
    r = run(["scripts/backup.sh"], AGE_RECIPIENT="", BACKUP_DIR=str(tmp_path / "b"), PG_DSN=dsn())
    assert r.returncode == 2 and not list((tmp_path / "b").glob("*")) if (tmp_path / "b").exists() else r.returncode == 2
    r = run(["scripts/backup.sh"], AGE_RECIPIENT="age1notakey", BACKUP_DIR=str(tmp_path / "b2"), PG_DSN=dsn())
    assert r.returncode != 0 and not list((tmp_path / "b2").glob("tormail-*.dump.age"))
