# Production readiness assessment

Date of assessment: 30 Nov 2026. Written by the developer of this code, not by an independent party.

## Verdict

**Not ready for people whose safety depends on it, and not ready for public launch at scale.**
It is reasonable for a **small pilot among people who understand the limits** (a few dozen active users, operator you trust, accepting that there has been no independent audit and no run on real infrastructure). The reasons are below; each is a fact, not a hedge.

1. **No independent security audit.** Everything here was checked by the same author with automated tools and tests.
2. **Never run on real infrastructure.** The Docker Compose stack, the real Tor container, systemd timers, SSH-signature update verification and a full disaster-recovery run on a second host have *not* been exercised. They are written and their config is unit-tested, nothing more.
3. **Browser-side encryption trusts the server's JavaScript.** An operator (or an attacker who controls the server) who changes the code can read everything users type. This is inherent to a web app and is not fixed here (THREAT_MODEL §9–10).
4. **Measured capacity is low.** On a 2-vCPU box shared with the load generator, ~20 active accounts / ~16 msg/s ran clean; 50 active accounts saturated it (`docs/LOAD_TEST.md`). Single app instance only.
5. **No forward secrecy**, a removed member keeps what they already received, and the operator sees metadata (full list in THREAT_MODEL §10).

## What exists and how it was verified

Test totals from the last full run: **248 Python tests pass on PostgreSQL 16.15** (244 pass + 4 skipped on SQLite: the 4 need real row locking or PostgreSQL); **45 browser end-to-end tests pass** (real Chromium, real OpenPGP.js, real server, includes automated accessibility audits). Lint/security gates (ruff F/E9/S/BLE) pass. Regression tests were mutation-checked (the fix removed, the test fails) for: idempotent retries, replayed edits, rate-limit race, server-added-member warning.

| Area | State | Evidence |
|---|---|---|
| Zero-access mail and chat (server stores only OpenPGP ciphertext; keys made and kept in the browser) | **Done, verified** | e2e `test_server_never_sees_chat_plaintext`; `test_zero_access.py` (every column classified; non-OpenPGP rejected); no endpoint accepts or returns private keys unless the operator opts into passphrase-protected backup (off by default) |
| Admin cannot read messages / keys | **Done, verified** | `test_admin.py`: admin gets 404 on others' chats/blobs/mail; no admin response contains ciphertext, subject, key, token or hash fields |
| Unauthorized users blocked | **Done, verified** | chat/mail isolation tests, route sweep (every route checked unauthenticated and as a stranger) |
| Removed group member cannot read later messages | **Done, verified with real crypto** | e2e: same stored ciphertext opens for a current member and not for the removed one |
| Plaintext not in logs | **Done, tested** | `test_logs_never_contain_message_content_usernames_or_passwords` (incl. the error path); exception messages are never logged, only the class name |
| Encrypted backups, tested restore | **Done on PostgreSQL 16 + age; not on real infra** | `tests/test_backup_restore.py`; `docs/BACKUP_RESTORE.md` lists what was and was not verified |
| Operator dashboard (`/admin`): health, resources, accounts (search, suspend/restore), registration switch, security events, backup/release status | **Done, browser-tested** | `tests/e2e/test_admin_ui.py` (hidden from non-operators; suspension ends sessions at once; registration toggle works; axe audit light/dark). Operators are created only via `python -m scripts.admin` on the server |
| Accounts: register (proof-of-work), login backoff, sessions, password change, account deletion, suspension | Done, tested | |
| Mail: encrypted send, inbox/sent/trash, quotas | Done, tested | no mail search (subjects are encrypted; searching would need client-side indexing, not built) |
| Chat: 1:1 and groups, group admins, rename, files/images (metadata stripped), reactions, edit/delete, read receipts (opt-out), disappearing messages (per chat and per message), search/filter of the chat list | Done, tested in browser | search covers chat names and recent contacts only, not message text |
| Honest delivery states | **Done** | "Sending…" while in flight; a failed send keeps your text and shows the error (no phantom message); "Sent" appears only after the server stored it; "Read" only if receipts are on. A "Delivered" state is deliberately absent: it would reveal whether someone is online |
| No lost / duplicate messages on retry | Done, tested | client-chosen id + unique constraint; e2e test where the response is lost and the client retries: exactly one message stored |
| Real-time reliability | Partial | long-poll with reconnect and cursors; single instance only (wake-ups are in-process) |
| Reliability engineering | Done, tested | bounded DB pool + pre-ping + statement timeouts, `/livez` `/readyz`, graceful shutdown wakes pollers, 503 on DB failure, generic 500, **outage drill on real PostgreSQL: recovers with no app restart** |
| Load testing | Done, **results are modest** | `docs/LOAD_TEST.md`; found and fixed a real race (503 under concurrent registration) |
| Group roster signed by an admin | **Done, browser-tested** | a member the server adds on its own produces a warning in everyone's browser; limitations in THREAT_MODEL §10 |
| Key management | Partial | key rotation (one active key, rate-limited), TOFU pinning with a loud warning on key change, fingerprint display and "fingerprints match" confirmation. **Not built:** revocation certificates, social-recovery or server-side key escrow (deliberately: it would break zero-access) |
| Secure updates | Written, unit-tested, **never run end to end** | signed tags only, fast-forward only, pre-update encrypted backup, health wait, rollback (migrations are not undone). `release.json` for the dashboard |
| Docker / deployment | Written, config-tested | read-only containers, non-root, Unix socket to Tor, no published ports, resource limits. `check_exposure.sh`. **Never started in this environment** (no Docker daemon available) |
| Database migrations | Done | Alembic 0001–0004; tests build the schema from migrations as well as from the models |
| Monitoring | Basic by design | counters, health, events inside the dashboard; no external metrics stack, nothing that records who did what with content |

## Known limitations (all of these are real)

- Server-delivered JavaScript can defeat E2EE (see verdict 3). Users who need this protection must run their own instance and verify `/.well-known/assets.json`.
- No forward secrecy / no post-compromise security. Removing someone does not delete what they already have.
- Metadata visible to the operator (THREAT_MODEL §10).
- Disappearing messages are best-effort (they can be copied; a dishonest server can ignore the timer).
- A removed member re-added by a hostile server using an old signed roster is not flagged.
- 1:1 chats rely on key pinning and out-of-band fingerprint comparison; users who never compare fingerprints get TOFU-level protection only.
- Backups are periodic dumps: RPO up to the backup interval; no point-in-time recovery.
- Capacity: see `docs/LOAD_TEST.md`; no horizontal scaling.
- Password hashes in a stolen database can be attacked offline if the password is weak.
- Tor does not make users anonymous against a global adversary or against their own device being compromised.

## Before real users: required steps

1. Independent security review of the crypto flows and the JavaScript delivery model.
2. A full run on real infrastructure: `docker compose up`, a real onion address, `scripts/check_exposure.sh`, the update script against a real signed tag, the systemd timers, and a restore on a second host. Fix what breaks; expect something to.
3. Load test again on the target hardware over Tor.
4. Decide your operator policy (who is an operator, what is logged, how abuse reports are handled) and publish it (`docs/PRIVACY_POLICY_TEMPLATE.md`).

## Files

`SECURITY.md`, `THREAT_MODEL.md` (§10 attacker classes), `SECURITY_AUDIT.md`, `DEPLOYMENT_SECURITY.md`, `docs/INSTALL.md`, `docs/BACKUP_RESTORE.md`, `docs/LOAD_TEST.md`, `docs/UI_REDESIGN.md`. `docs/UPDATES.md`, `docs/UI_REDESIGN.md`.
