# Security audit: Tor-Mail

Date: 2026-11-29. Method: code review plus automated tests and scanners run against this repository.
Reviewer: the author of the code (Claude), **not an independent party**. This is a self-audit; it can miss what its author
could not see. Get an independent review of the cryptography and the code before relying on this for people at risk.
Nothing here claims Tor-Mail is unhackable or that it provides complete anonymity.

## 1. Executive summary
The audit found **four real problems and fixed all four**, each with a test that fails without the fix. None allowed
reading another user's messages. The design limits that remain (a malicious server controlling the JavaScript, metadata,
no forward secrecy) are architectural and are described in `THREAT_MODEL.md`, not fixed.

| # | Severity | Finding | Status |
|---|---|---|---|
| 1 | Medium | A hostile server could replay an old **edit or reaction** to undo a later edit | Fixed, tested |
| 2 | Medium | No **storage quota** per account: one account could fill the disk with attachments or sent mail | Fixed, tested |
| 3 | Medium | The **server-side private-key backup** (passphrase-encrypted) was available on every install, against the rule that private keys are never stored by the server | Now **off by default**, operator switch, tested |
| 4 | Low | `TORMAIL_OPERATOR_CONTACT` (documented) **never reached the app container**, so the privacy page showed no contact | Fixed, tested |
| 5 | Info | One unused import; no CI to run tests and scanners | Import removed; CI workflow added (not yet run on GitHub) |

## 2. Inventory: what was reviewed
"Read in this pass" means the file was read line by line during this audit. "Earlier" means it was written and tested in
earlier phases and covered by automated tests, but **not re-read line by line in this pass**.

| Component | Status |
|---|---|
| `app/deps.py`, `app/main.py`, `app/config.py` | Read in this pass |
| `app/security/` (headers, passwords, policy, ratelimit, pow) | Read in this pass |
| `app/services/auth.py`, `routes/auth.py`, `routes/account.py`, `routes/health.py`, `routes/pages.py` | Read in this pass |
| `app/services/keys.py`, `routes/keys.py` | Read in this pass |
| `app/services/chat.py` (send, edit/delete, blobs, read, timers, rename, roles) and `routes/chats.py` | Read in this pass (membership and the remaining functions: earlier) |
| `app/services/mailbox.py`, `routes/mailbox.py` | Send and authorization queries read in this pass; the rest: earlier |
| `app/static/js/crypto.js`, `files.js` | Read in this pass |
| `app/static/js/chat.js` | Decoding, verification and timeline read in this pass; the rest: earlier |
| `app/static/js/app.js`, `mail.js`, `chat-ui.js`, templates, CSS | Searched for `innerHTML`, `eval`, storage, external URLs, navigation and notifications; **not read in full** |
| `Dockerfile`, `tor/Dockerfile`, `docker-compose.yml`, `tor/torrc` | Read in this pass |
| `scripts/update.sh`, systemd units | Read in this pass |
| `scripts/purge.py`, `healthcheck.py`, `check_exposure.sh`, `deployment/TOR.md` | Earlier |
| `models/`, `migrations/` | Earlier (migrations checked on SQLite and PostgreSQL) |
| `requirements.lock` and vendored OpenPGP.js 6.3.2 | Dependencies scanned; hash of the vendored file checked |
| GitHub Actions | None existed; one was added in this pass |

## 3. Tools and tests run, with results
| Check | Result |
|---|---|
| Python tests, SQLite | 218 passed |
| Python tests, PostgreSQL 16 | 218 passed (same suite) |
| Real-browser tests (Chromium, two or three users, real encryption, axe accessibility) | 35 passed |
| Bandit, whole `app/` and `scripts/` | 0 issues (low, medium, high) |
| Ruff, rules F, E9, S, BLE | clean (the only hit was an unused import, removed). Ruff's style rules report many findings (e.g. FastAPI's `Depends` in defaults) that are not security issues and were not changed |
| pip-audit on `requirements.lock` | No known vulnerabilities (2026-11-29) |
| OpenPGP.js 6.3.2 advisories | The known signature-spoofing flaw, [CVE-2025-47934](https://nvd.nist.gov/vuln/detail/CVE-2025-47934), affects 6.0.0 to 6.1.0 and earlier 5.x. 6.3.2 is newer, so not affected |
| Route sweep (`tests/test_route_sweep.py`) | Every API route taken from the OpenAPI schema refuses anonymous callers; every state-changing route refuses a missing CSRF token. Mutation check: removing CSRF from one route made it fail |
| Web probes (`tests/test_web_probes.py`) | Path traversal on `/static`, docs off in production, no stack traces or banners in errors, passwords never echoed, no CORS, no caching or compression of API responses, cookie flags, session rotation at login, logout kills the token, one session's CSRF token useless in another, no username enumeration in login responses |
| Mutation tests for each fix below | Each new test fails when its fix is removed |

**Not run, and why:**
- **Semgrep**: its rule sets could not be downloaded from the sandbox.
- **OWASP ZAP, Trivy, Hadolint, Docker image scans, `docker compose up`**: not installed or no container runtime in the sandbox. Container hardening was reviewed by reading the files and by `tests/test_deployment_config.py`; **no image was built or scanned**.
- **A real Tor onion service**, Tor Browser behaviour, and load or denial-of-service tests.
- **The CI workflow** has not run on GitHub.

## 4. Findings in detail

### 1. Replayed edits and reactions (Medium)
- **Where:** `app/static/js/chat.js`, `timeline()`.
- **Cause:** only a repeated *message* id was ignored. An edit or reaction carries its own id inside the signed payload, but a second copy of it was applied again.
- **Impact:** a hostile or compromised server could copy the ciphertext of an old edit into a later position and make clients show the old text. It cannot forge anything, only revert.
- **Fix:** every event id is applied once; later copies are ignored.
- **Evidence:** `tests/e2e/test_chat_ui.py::test_server_replaying_an_old_edit_does_not_revert_the_text` inserts the replay directly into the database. Before the fix the second user saw `['second']`; after it, `third`.
- **Remaining:** the server can still drop or delay messages, and cannot be stopped from replaying an event whose original has already expired.

### 2. No per-account storage quota (Medium, availability)
- **Where:** `app/services/chat.py` `upload_blob`, `app/services/mailbox.py` `send`.
- **Cause:** only per-request size and daily counts limited storage; the total an account could keep was unbounded.
- **Fix:** `TORMAIL_CHAT_USER_BLOB_QUOTA_BYTES` (50 MiB) and `TORMAIL_MAIL_USER_SENT_QUOTA_BYTES` (100 MiB); deleting or expiring content frees space.
- **Evidence:** `test_attachment_storage_quota_per_account` and `test_sent_mail_storage_quota_per_account`.
- **Remaining:** many accounts together can still fill a disk; monitor free space. Each account costs a proof of work and counts against the registration limit.

### 3. Server-side private key backup (Medium)
- **Where:** `app/services/keys.py`, `routes/keys.py`, key page.
- **Cause:** users could opt in to store their passphrase-protected private key on the server. The key is encrypted in the browser, but anyone with the database could guess the passphrase offline. It conflicted with "private keys are never stored by the server".
- **Fix:** new `TORMAIL_ALLOW_SERVER_KEY_BACKUP`, default **false**. When off, the server refuses such uploads and the page hides the option; users who already stored a copy can still see and remove it. Existing installs that used the feature must set it to `true` to offer it again.
- **Evidence:** `test_server_key_backup_is_refused_unless_the_operator_enables_it`; the browser test for the opt-in flow now enables it explicitly.
- **Remaining:** when an operator turns it on, weak passphrases are crackable offline.

### 4. Operator contact never reached the container (Low)
- **Where:** `docker-compose.yml`.
- **Cause:** the app service lists its environment variables explicitly, and this one was missing, so `.env` was ignored.
- **Fix:** passed through (with the key-backup switch); documented in `.env.example`.
- **Evidence:** `test_settings_documented_for_operators_reach_the_app_container`.

## 5. Things checked that held up
Argon2id parameters and the production refusal of weak ones; identical login responses and a dummy hash for unknown users;
per-username lockout and global login budget; server-side sessions storing only a SHA-256 of the cookie token, rotation at
login, idle and absolute expiry, revocation on logout and password change; CSRF token bound to the session; no inline script
or style and a strict CSP; no `innerHTML` or `eval`; no external requests or fonts; users cannot reach other users' mail,
chats, attachments or sessions by changing an identifier; group changes are checked on the server; late joiners and removed
members cannot read earlier history or attachments; uploads are size-capped and stored under random identifiers, never as
files; rate limits on sending, probing, attachments and new chats; Unix-socket permissions; no host ports published;
database and app on an internal network; containers drop all capabilities and run read-only; the update path verifies
signatures and refuses rollbacks.

## 6. Remaining risks (not fixed)
1. **A compromised server can serve malicious JavaScript** and read everything its users type. Browser-side encryption cannot prevent that (`THREAT_MODEL.md` section 9).
2. **Metadata** (who, when, sizes, membership, timers, read positions) is visible to the operator.
3. **No forward secrecy:** a stolen private key reads old stored messages.
4. **Group membership is controlled by the server**; changes are detected by clients but not prevented.
5. **The application uses the database owner role**, so a SQL injection bug would have full rights. None was found; splitting migration and runtime roles is a planned improvement.
6. **Username lockout can be abused** to lock out a known username for up to 15 minutes (a deliberate trade-off against password guessing).
7. **Base images are not pinned by digest** and images are not scanned (see `DEPLOYMENT_SECURITY.md`).
8. **Disappearing and deleted messages** cannot recall copies, screenshots or downloaded files.
9. **No independent audit**, and the Docker, Tor and update parts are untested on real infrastructure.

## 7. Recommended next steps
1. Build the stack on a real host, run `scripts/check_exposure.sh`, scan the images, and do a restore test.
2. Pin the CI actions and base images by digest; run the CI on GitHub.
3. Commission an independent review of `crypto.js`, `chat.js` and the key-change flow.
4. Split the database roles.
5. Consider reproducible builds and published release hashes for independent verification of the JavaScript.

## Scanner run, 30 November 2026
- `bandit -r app scripts -ll` (medium and high severity): no findings.
- `pip-audit -r requirements.lock`: no known vulnerabilities reported at the time of the run.
- `semgrep` was started with the Python and JavaScript rule packs but was stopped by a timeout before finishing, so **no Semgrep result exists**. The vendored `openpgp.min.js` was not re-checked against advisories in this run.
- Found and fixed: unlimited concurrent Argon2id hashing (memory exhaustion under a login burst). Now capped, see `docs/SCALING.md` item 3 and `tests/test_auth_concurrency.py`.
- Not done from the audit prompt: MFA and re-authentication for administrators, an external dependency scan in CI beyond the existing workflow, reproducible client builds, an independent audit.
- Added: administrators must re-enter their own password to delete an account or remove an administrator (wrong password: 403, audited as denied `reauth`). Test: `test_destructive_admin_actions_need_the_administrators_password_again`. Browser test updated. MFA is still not implemented.
- Re-authentication now uses the same throttled password check as sign-in (lockout after repeated wrong guesses; tests `test_reauthentication_guesses_are_throttled_like_sign_in`). Admin activity alerts added to the Security page (`test_repeated_denials_raise_an_alert_in_the_security_summary`). Added TOTP authenticator sign-in for administrators (`tests/test_admin_mfa.py`, RFC 6238 vectors, replay, throttling; browser test). Also fixed: a failed sign-in was treated as an expired session and cleared the form. Still open from the audit prompt: MFA for ordinary users, push/email alerts, reproducible client builds, Semgrep, independent review.
