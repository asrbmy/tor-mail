# Backup and disaster recovery

## What a backup contains (and does not)

A backup is a PostgreSQL dump. Because the server only ever stores ciphertext, it holds **no readable message text, subjects, attachments or private keys** (unless you enabled the optional passphrase-protected key backup). It does hold usernames, Argon2id password hashes, public keys, chat membership, and timing/size metadata. That is why backups are **encrypted with `age` before they touch the disk**, and why the decryption key must live **off the server**.

A restored backup does not weaken zero-access: users' private keys are in their browsers and in the key backups they chose to download. **If a user lost both, restoring the database does not bring their old messages back** and nothing the operator does can.

## Set up

1. On your own machine: `age-keygen -o tormail-backup-key.txt`. Keep this file offline (password manager, safe). Put only the public line (`age1...`) on the server.
2. Create `/etc/tormail/backup.env` (mode 0600):
   ```
   AGE_RECIPIENT=age1...
   BACKUP_DIR=/var/backups/tormail
   STATUS_DIR=/opt/tor-mail/status
   BACKUP_KEEP=14
   BACKUP_CMD=docker compose -f /opt/tor-mail/docker-compose.yml exec -T db pg_dump -U tormail -Fc tormail
   ```
3. Install `deployment/*.service` and `*.timer` into `/etc/systemd/system/`, then `systemctl enable --now tormail-backup.timer tormail-purge.timer`.
4. Also back up the **Tor onion key volume** (`torkeys`). Losing it changes your `.onion` address. It is a secret; store it as carefully as the age key.

`scripts/backup.sh` writes `tormail-<UTC time>.dump.age` (mode 0600, directory 0700) plus a `.sha256`, deletes backups beyond `BACKUP_KEEP` (so deleted accounts do not live on forever), and writes `backup.json` to `STATUS_DIR` (shown read-only on the operator page). It refuses to run without a recipient, and a failed run leaves no partial file.

## Prove that restore works (do this before you need it)

`scripts/verify_restore.sh` restores the newest backup into a throw-away database **on a separate PostgreSQL server (set `SCRATCH_ADMIN_DSN`)**, checks the schema, optionally compares row counts with the live database (`SOURCE_DSN`), drops the scratch database, and records the time in `STATUS_DIR` so the dashboard shows "restore verified at …". Needs the age *identity*, so run it on a machine that is allowed to hold it, not on the app server. Weekly timer provided (`tormail-restore-test.timer`).

What I verified with real tools (PostgreSQL 16.15 + age 1.1.1, `tests/test_backup_restore.py`): the backup file is age-encrypted and contains no usernames or dump headers; a tampered file is rejected by checksum; a wrong key cannot open it; restore into a scratch database succeeds and row counts match; `restore.sh` refuses a non-empty target; retention deletes old files; the status file records the verification. **Not verified:** restore on a different host, a Docker/compose volume restore, restore after a major PostgreSQL upgrade, point-in-time recovery (not provided: only periodic dumps, so you can lose up to one backup interval of data).

## Disaster recovery steps

1. Provision a new host, install Docker, check out the same release tag.
2. Bring up only the database: `docker compose up -d db`.
3. On a machine with the age identity: decrypt and restore into the empty `tormail` database: `AGE_IDENTITY=tormail-backup-key.txt scripts/restore.sh BACKUP.dump.age postgresql://tormail@HOST:5432/tormail`.
4. Restore the `torkeys` volume (same `.onion`), then `docker compose up -d`.
5. Check `/readyz`, sign in with a test account, and tell users that messages sent after the backup time may be missing (they will notice via missing history, not via errors).
6. Sessions are in the database: every restored session is valid again. If you restore after a suspected compromise, run `UPDATE sessions` deletion (or truncate the table) first so everyone signs in afresh.

Realistic targets with the provided timer: **RPO up to 24 h** (daily dump), **RTO about an hour** if the age key and release are at hand. I have not timed a full DR on real infrastructure.
