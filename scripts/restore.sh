#!/usr/bin/env bash
# Restore an encrypted backup into an EMPTY database, then check it.
#
#   scripts/restore.sh BACKUP.dump.age TARGET_DSN        (AGE_IDENTITY=/path/to/age-key.txt, PGPASSWORD if needed)
#
# Refuses to touch a database that already has tables, so it cannot overwrite live data by mistake.
# To make a scratch copy for a restore test use scripts/verify_restore.sh instead.
set -euo pipefail
umask 077
[ $# -eq 2 ] || { sed -n '2,8p' "$0"; exit 2; }
file="$1"; dsn="$2"
[ -f "$file" ] || { echo "event=restore_failed reason=no_such_file" >&2; exit 2; }
[ -n "${AGE_IDENTITY:-}" ] && [ -f "$AGE_IDENTITY" ] || { echo "event=restore_failed reason=AGE_IDENTITY_not_set" >&2; exit 2; }
if [ -f "$file.sha256" ]; then
  (cd "$(dirname "$file")" && sha256sum -c --quiet "$(basename "$file").sha256") || { echo "event=restore_failed reason=checksum_mismatch" >&2; exit 1; }
fi
existing="$(psql "$dsn" -Atc "select count(*) from information_schema.tables where table_schema='public'")"
[ "$existing" = "0" ] || { echo "event=restore_failed reason=target_not_empty tables=$existing" >&2; exit 1; }
age -d -i "$AGE_IDENTITY" < "$file" | pg_restore --no-owner --exit-on-error --dbname="$dsn" || { echo "event=restore_failed reason=pg_restore" >&2; exit 1; }
version="$(psql "$dsn" -Atc 'select version_num from alembic_version')"
users="$(psql "$dsn" -Atc 'select count(*) from users')"
echo "event=restore_done schema_version=$version accounts=$users"
