# Tor-Mail

A Tor-only, closed-system webmail with browser-side OpenPGP end-to-end encryption.

**Status: Phase 6 of 10 (adds the Tor onion-service deployment: Docker Compose, torrc, hardening).**
The inbox/compose/login UI (Phase 7) is not built yet, so for now the JSON API plus `/keys` are the only interfaces.
The server can only check that a message *looks* like armored OpenPGP; it cannot prove it is encrypted. Encryption is enforced by the client code, which the server delivers (see ARCHITECTURE.md 4.3). See `ARCHITECTURE.md`
for the plan and `THREAT_MODEL.md` for what this system does and does not protect.

Addresses look like `username@<onion-host>.onion` but are **application-level only**:
they cannot exchange mail with Gmail or any other SMTP provider.
This is not "completely anonymous". Tor does not protect against a malicious operator
serving altered JavaScript, and metadata (who writes to whom, when, sizes) stays visible
to the operator.

## Run locally

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
alembic upgrade head          # create the schema
python -m pytest              # add TORMAIL_TEST_DATABASE_URL=postgresql+psycopg://... to test on PostgreSQL
uvicorn app.main:factory --factory --host 127.0.0.1 --port 8000
```

Production mode (`TORMAIL_ENV=production`) refuses to start with a weak secret,
a non-loopback bind address, disabled secure cookies, SQLite, or weak Argon2id settings.

## Deploy as an onion service (Docker)

```bash
cp .env.example .env            # set TORMAIL_SECRET_KEY and POSTGRES_PASSWORD
docker compose up -d --build
docker compose exec tor cat /var/lib/tor/tormail/hostname
./scripts/check_exposure.sh
```

Read `deployment/TOR.md` first: it explains the design, what to back up, and a host hardening checklist.
The container build and Tor itself have not been run in the development environment; the configuration is
checked by tests, but verify on your host with `scripts/check_exposure.sh`.

## Browser end-to-end tests

```bash
pip install playwright && playwright install chromium   # once
python -m pytest tests/e2e                                # real server + headless Chromium under the real CSP
```

## Maintenance

`python -m scripts.purge` removes trash older than `TORMAIL_TRASH_PURGE_DAYS` (30), expired sessions and stale rate-limit rows. Run it daily.

## Layout

See `ARCHITECTURE.md` section 5.1.

## Dependencies
`requirements.in` lists direct runtime dependencies; `requirements.lock` is the hash-pinned full set used by the Docker build
(`pip install --require-hashes`). Regenerate with `pip-compile --generate-hashes --allow-unsafe -o requirements.lock requirements.in`, then run `pip-audit -r requirements.lock` and the test suite.
Docs: `docs/INSTALL.md` (install, Fedora, PostgreSQL, updates, backup, troubleshooting), `docs/PRIVACY_POLICY_TEMPLATE.md`, `docs/SECURITY_REVIEW.md`, `deployment/TOR.md`.


## Chat
Direct chats and groups with live updates (long polling over the onion service), replies, reactions, edits, delete-for-everyone, read receipts (optional), disappearing messages, and encrypted image/file attachments (metadata is removed from photos in the browser before upload). Everything readable is encrypted and signed in the browser; see `THREAT_MODEL.md` section 8 for the limits. Not included on purpose: calls, bots, public channels, typing indicators and online status.

Production status, honestly: `PRODUCTION_READINESS.md` (read first), `docs/LOAD_TEST.md`, `docs/BACKUP_RESTORE.md`. Operator dashboard: `python -m scripts.admin promote NAME`, then open `/admin`; it shows health and accounts, never messages.

See also `SECURITY.md`, `SECURITY_AUDIT.md` (what was checked, what was found), `DEPLOYMENT_SECURITY.md` and `THREAT_MODEL.md`.

### Chat limits (read before relying on it)
- **Groups and timers.** Admins can rename a group and make other members admins (you can only step down yourself, never demote someone else). Each message can have its own timer, shorter than the chat's timer.
- **No forward secrecy.** Messages are encrypted to long-lived OpenPGP keys, so someone who gets your private key and a copy of the stored ciphertext can read old messages. Fixing that needs a different protocol (per-session ratcheting keys), not a setting; I did not make one up. Disappearing messages and deleting your account reduce what is stored, but do not replace it.
- **Group membership.** The service decides who is in a group. Messages are always encrypted to the current member list, and people see a notice when the list changes, and the member list is signed by a group admin inside the encrypted group data, so an account the server adds on its own triggers a warning in everyone's browser. A hostile server could still drop messages unnoticed, or re-add a removed member using an old list.
- **Disappearing messages are best-effort.** They are deleted from the server, but they can't stop screenshots, copies, or a server that ignores the timer.
- **Server metadata.** The service still sees who is in each chat, who sent what and when, sizes, timers and read positions. This is described on the privacy page, in `THREAT_MODEL.md` (section 8) and in `docs/SECURITY_REVIEW.md`.

## Automatic updates
`scripts/update.sh` plus the systemd timer in `deployment/` install new **signed** releases from `https://github.com/asrbmy/tor-mail` after an encrypted backup, with health check and rollback. Setup, trust model and troubleshooting: `docs/UPDATES.md`.
