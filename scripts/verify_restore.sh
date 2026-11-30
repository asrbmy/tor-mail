#!/usr/bin/env bash
# Restore test: restores the newest backup into a throw-away database on a SEPARATE PostgreSQL server (or at least a
# separate database), compares it with the source, then drops it. Run it regularly (see deployment/); a backup
# that has never been restored is a hope, not a backup.
#
#   BACKUP_DIR, AGE_IDENTITY   as for restore.sh (the identity is only needed for this check; keep it off the app server)
#   SCRATCH_ADMIN_DSN          admin connection to the scratch server, e.g. postgresql://postgres@scratch:5432/postgres
#   SOURCE_DSN                 optional: live database, to compare table row counts (allowed to be slightly newer)
#   STATUS_DIR                 optional: records the time of the last successful check
set -euo pipefail
umask 077
BACKUP_DIR="${BACKUP_DIR:-/var/backups/tormail}"
: "${SCRATCH_ADMIN_DSN:?set SCRATCH_ADMIN_DSN}"
newest="$(ls -1t "$BACKUP_DIR"/tormail-*.dump.age 2>/dev/null | head -1 || true)"
[ -n "$newest" ] || { echo "event=restore_test_failed reason=no_backup_found" >&2; exit 1; }
name="tormail_restore_check_$(date -u +%Y%m%d%H%M%S)_$$"
psql "$SCRATCH_ADMIN_DSN" -qAtc "create database $name"
cleanup() { psql "$SCRATCH_ADMIN_DSN" -qAtc "drop database if exists $name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
scratch_dsn="$(python3 - "$SCRATCH_ADMIN_DSN" "$name" <<'PY'
import sys
from urllib.parse import urlsplit, urlunsplit
u = urlsplit(sys.argv[1]); print(urlunsplit((u.scheme, u.netloc, "/" + sys.argv[2], u.query, "")))
PY
)"
"$(dirname "$0")/restore.sh" "$newest" "$scratch_dsn"
tables="$(psql "$scratch_dsn" -Atc "select count(*) from information_schema.tables where table_schema='public'")"
[ "$tables" -ge 10 ] || { echo "event=restore_test_failed reason=too_few_tables tables=$tables" >&2; exit 1; }
if [ -n "${SOURCE_DSN:-}" ]; then
  for t in users user_keys messages chats chat_members chat_messages chat_blobs; do
    a="$(psql "$SOURCE_DSN" -Atc "select count(*) from $t")"; b="$(psql "$scratch_dsn" -Atc "select count(*) from $t")"
    [ "$b" -le "$a" ] || { echo "event=restore_test_failed reason=restored_has_more_rows table=$t" >&2; exit 1; }
    echo "table=$t live=$a restored=$b"
  done
fi
if [ -n "${STATUS_DIR:-}" ]; then mkdir -p "$STATUS_DIR"; date -u +%Y-%m-%dT%H:%M:%SZ > "$STATUS_DIR/.restore_verified"; fi
echo "event=restore_test_ok file=$(basename "$newest") tables=$tables"
