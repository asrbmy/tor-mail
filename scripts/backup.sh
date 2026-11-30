#!/usr/bin/env bash
# Encrypted database backup. Run from cron / the systemd timer in deployment/.
#
#   AGE_RECIPIENT   (required) age public key(s), comma separated. Only the matching private key can open a backup;
#                   keep that key OFF this server, otherwise a stolen server also yields the backups.
#   BACKUP_DIR      where files go (default /var/backups/tormail, mode 0700)
#   BACKUP_KEEP     how many to keep (default 14). Old files are deleted so that deleted accounts do not live on.
#   STATUS_DIR      if set, writes backup.json there (shown on the operator page; contains no user data)
#   PG_DSN          connection string without password, e.g. postgresql://tormail@db:5432/tormail  (password: PGPASSWORD)
#   BACKUP_CMD      alternative dump command that writes a pg_dump custom-format stream to stdout
#                   (e.g. "docker compose exec -T db pg_dump -U tormail -Fc tormail")
#
# What a backup holds: exactly what the database holds. Message bodies, subjects, attachments and private keys are
# ciphertext produced in users' browsers, so a backup cannot expose them either. It does hold usernames, password
# hashes, membership lists and timing metadata, which is why the file is encrypted before it touches disk.
set -euo pipefail
umask 077

BACKUP_DIR="${BACKUP_DIR:-/var/backups/tormail}"
BACKUP_KEEP="${BACKUP_KEEP:-14}"
STATUS_DIR="${STATUS_DIR:-}"
[ -n "${AGE_RECIPIENT:-}" ] || { echo "event=backup_failed reason=AGE_RECIPIENT_not_set" >&2; exit 2; }
command -v age >/dev/null || { echo "event=backup_failed reason=age_not_installed" >&2; exit 2; }
mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
final="$BACKUP_DIR/tormail-$stamp.dump.age"
tmp="$final.partial"
trap 'rm -f "$tmp"' EXIT

status() {   # status ok|failed
  [ -n "$STATUS_DIR" ] || return 0
  mkdir -p "$STATUS_DIR"
  local ok=false verified=null
  [ "$1" = ok ] && ok=true
  [ -s "$STATUS_DIR/.restore_verified" ] && verified="\"$(head -c 40 "$STATUS_DIR/.restore_verified" | tr -d '\n"\\')\""
  printf '{"ok": %s, "at": "%s", "file": "%s", "bytes": %s, "sha256": "%s", "kept": %s, "encrypted": true, "restore_verified_at": %s}\n' \
    "$ok" "$stamp" "$(basename "$final")" "${size:-0}" "${sum:-}" "${kept:-0}" "$verified" > "$STATUS_DIR/backup.json.new"
  mv "$STATUS_DIR/backup.json.new" "$STATUS_DIR/backup.json"
  tr -d '\n' < "$STATUS_DIR/backup.json" >> "$STATUS_DIR/backup-history.jsonl"; echo >> "$STATUS_DIR/backup-history.jsonl"
}
fail() { echo "event=backup_failed reason=$1" >&2; status failed; exit 1; }

recipients=()
IFS=',' read -ra parts <<<"$AGE_RECIPIENT"
for r in "${parts[@]}"; do recipients+=(-r "$r"); done

if [ -n "${BACKUP_CMD:-}" ]; then
  bash -c "$BACKUP_CMD" | age "${recipients[@]}" > "$tmp" || fail dump_or_encrypt_failed
else
  [ -n "${PG_DSN:-}" ] || fail PG_DSN_not_set
  pg_dump --format=custom --no-owner --dbname="$PG_DSN" | age "${recipients[@]}" > "$tmp" || fail dump_or_encrypt_failed
fi
[ -s "$tmp" ] || fail empty_backup
mv "$tmp" "$final"
size="$(stat -c %s "$final")"
sum="$(sha256sum "$final" | cut -d' ' -f1)"
echo "$sum  $(basename "$final")" > "$final.sha256"
ls -1t "$BACKUP_DIR"/tormail-*.dump.age 2>/dev/null | tail -n +"$((BACKUP_KEEP + 1))" | while read -r old; do rm -f -- "$old" "$old.sha256"; done
kept="$(ls -1 "$BACKUP_DIR"/tormail-*.dump.age | wc -l)"
status ok
echo "event=backup_done file=$(basename "$final") bytes=$size kept=$kept"
