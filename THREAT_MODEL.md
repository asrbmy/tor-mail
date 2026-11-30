# Tor-Mail: Threat Model (Phase 1)

## 1. Assets

| Asset | Why it matters |
|---|---|
| Message plaintext (subject, body) | Core user secret |
| User private keys and key passphrases | Anyone holding them can read that user's mail |
| Login credentials and sessions | Account takeover, impersonation |
| Social graph (who messages whom, when) | Sensitive even without content |
| Server's real network location | Operator safety and service availability |
| Onion identity key (`hs_ed25519_secret_key`) | Service identity; theft allows impersonation |
| Database and backups | Everything at rest |

## 2. Adversaries

| ID | Adversary | Capability |
|---|---|---|
| A1 | Remote unauthenticated attacker | Reaches the onion site, can script requests |
| A2 | Malicious registered user | Valid account, probes authorization, spams |
| A3 | Database/backup thief | Reads DB dump or backup, no live access |
| A4 | Honest-but-curious operator | Has shell and DB access, runs unmodified code |
| A5 | Malicious or compromised operator | Can alter served JS and code |
| A6 | Network observer (ISP, local) | Sees the server's Tor traffic and timing |
| A7 | Global passive adversary | Can correlate traffic at both ends of Tor |
| A8 | Client-side attacker | Malware or XSS in the user's browser |

## 3. Threats and mitigations

| # | Threat | Adversary | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Reading another user's mailbox via IDOR | A2 | Every query scoped by authenticated user id; ownership checks in the service layer; dedicated tests per endpoint | Logic bugs; covered by tests, not eliminated |
| T2 | Password guessing | A1 | Argon2id, per-username backoff, global budget, long-password policy | Targeted temporary lockout (DoS) |
| T3 | Credential stuffing/account farming | A1 | Registration proof-of-work, global caps | Determined attackers with compute |
| T4 | Session theft or fixation | A1, A8 | Random tokens, hashed at rest, HttpOnly, SameSite=Strict, rotation at login, server-side revocation | XSS in a vulnerable page; strict CSP reduces |
| T5 | CSRF | A1 | Session-bound CSRF tokens, SameSite=Strict, no GET state changes | Low |
| T6 | XSS | A1, A2 | Autoescaping, no inline scripts, CSP, message content rendered as **plain text** only (no HTML mail, no remote content) | Low; a vendored-library vulnerability is the main path |
| T7 | DB or backup theft | A3 | Message content is ciphertext; passwords Argon2id; sessions hashed; backups encrypted (documented) | **Metadata exposed**: usernames, sender/recipient, timestamps, sizes, public keys |
| T8 | Operator reads mail | A4 | Server only holds ciphertext | Operator sees metadata and can see key/ciphertext structure |
| T9 | **Operator ships malicious JS** | A5 | CSP, vendored code, published asset hashes | **Not solved.** This is inherent to webmail. A standalone client is the real fix |
| T10 | Public-key substitution by server | A5 | Fingerprint display, user-marked verification | Users who do not verify are exposed |
| T11 | Server IP leak | A6 | Onion service only, no published ports, app and db on an internal network with no internet route, no outbound calls from app (tested), no external assets, hardening checklist | Host misconfiguration (other services, DNS, mail), hosting provider knowledge |
| T12 | Traffic correlation | A7 | Out of scope; Tor's limits apply | Accepted and stated |
| T13 | Spam/abuse and DoS | A1, A2 | Send limits, PoW, size caps, Tor onion DoS defenses | Resource exhaustion remains possible |
| T14 | Lost keys | User | Backup flow, honest warnings | Permanent message loss by design |
| T15 | Log leakage | A4 | Access logs off, scrubbed app logs, tests | Operator can add logging; cannot be technically prevented |
| T16 | Supply chain (Python/JS deps) | All | Pinned versions with hashes, `pip-audit`, vendored JS hash check | Zero-days |
| T17 | Timing side channels on login/username existence | A1 | Dummy-hash verification, generic errors | Registration necessarily reveals if a username is taken |
| T19 | Login-budget exhaustion: an attacker spends the global login budget (default 300/min) so legitimate logins get 429 | A1 | Budget is configurable; Tor onion-service PoW defenses throttle floods upstream | **Accepted:** global limits cannot distinguish users when IPs are unavailable; availability is traded for brute-force protection |
| T20 | Weakened CSP: `'wasm-unsafe-eval'` allows WebAssembly compilation | A8 | Needed for Argon2id key protection; JS `eval` and inline script stay blocked; all scripts same-origin and hash-published | Injected script from the same origin could run WASM; it could already run JS in that case |
| T21 | `Secure` session cookies returned by Tor Browser over a plain-HTTP hop between Tor and the app | A6, A4 | Tor forwards to a local Unix socket, not a network address; no proxy/CDN in between; HttpOnly + SameSite=Strict cookies | A deployment that puts a proxy or remote backend behind Tor would reintroduce it; root on the host can read the socket traffic (but also the app's memory) |
| T18 | Message-size/timing metadata analysis | A4, A3 | Optional padding of ciphertext to size buckets | Padding is future work; sizes visible in v1 |

## 4. What administrators can and cannot access

**Can access:** usernames; creation and last-login times; public keys and fingerprints; which user sent a message to which user; timestamps; ciphertext sizes; read/unread and folder state; session records; (if the user opted in) the passphrase-protected private key blob.

**Cannot access (assuming unmodified code and a non-trivial key passphrase):** subjects, bodies, private keys, key passphrases, login passwords (only hashes).

**Can access if malicious (T9):** anything a user types or decrypts in a modified page.

## 5. Out of scope

- Delivery to or from SMTP/external providers.
- Defense against a global passive adversary or Tor protocol breaks.
- Compromised user devices or browsers.
- Legal compulsion of the operator or hosting provider.
- Forward secrecy for stored messages: OpenPGP encrypts to a long-lived key, so a stolen private key plus stored ciphertext reveals history. Key rotation will be supported, but past ciphertext is not re-encrypted automatically.

## 6. Security properties we claim, and do not claim

We claim: ciphertext-only storage of message content; no password or private key exposure to the server in normal operation; no client IP storage; no third-party requests.

We do **not** claim: anonymity against capable adversaries; metadata privacy; protection from a malicious operator; resistance to endpoint compromise.

## 7. Assumptions

1. Users use Tor Browser, current version.
2. The operator runs the published code and keeps the host patched.
3. Cryptographic libraries (OpenPGP.js, argon2-cffi, Tor) are correct.
4. Users choose a strong key passphrase.


## 8. Chat (added after the first ten phases)

Chat reuses the mail trust model: the browser encrypts and signs, the server stores ciphertext. New threats and what we do about them:

| ID | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T22 | The service decides who is in a group, so a hostile server could add a rogue account, or drop and reorder messages | Every send carries the membership version it was encrypted for and the server refuses stale versions (409), so a message is never encrypted to an outdated list. Clients show a notice when the member list changed since they last looked. Messages are signed and bound to the chat id, so a ciphertext cannot be replayed into another chat or forged. Fingerprints can be verified per member | A server that adds a real, key-holding account will receive later messages until members notice the notice. Dropping, delaying or reordering messages is not detectable |
| T23 | Chat metadata: members, sender, timing, sizes, timer, read position, long-poll timing | Documented on the privacy page. Read receipts can be turned off per person. No typing indicators and no online status are implemented, on purpose | The operator can reconstruct who talks to whom and when |
| T24 | Disappearing messages promise more than they deliver | Server deletes ciphertext and attachments at expiry and hides them before the purge runs. Wording says what it cannot do | Screenshots, copies, a modified client, backups, or a server that ignores expiry |
| T25 | Attachment risks: image parser bugs, location and camera metadata, file-type confusion, storage exhaustion, rendering active content | Metadata is removed from JPEG, PNG, WebP and GIF by rewriting the container (not canvas, which Tor Browser randomises); unparseable images are refused. Type is decided by magic bytes, only four raster types are previewed, everything else is opaque `application/octet-stream` and download only. File names are sanitised. Size limit per file, five unsent uploads, daily upload cap. CSP allows `blob:` for images only | Tor Browser's image decoders are still exposed to attacker-chosen images. Other file types keep all their metadata. Orientation is the only EXIF field kept |
| T26 | Long-poll connections used for exhaustion | Four per user, 25 s each, no database session held while waiting, global body limits, rate limits | Tor-level flooding is out of scope |
| T27 | Read receipts and sending reveal activity | Receipts are optional and local; sending a message always marks you as having read up to that point | Unavoidable for a working chat |
| T28 | Group names, replies, edits and reactions forged by members | Edits and reactions only count when signed by the original sender; group titles are signed by a member | A malicious member can still send misleading but validly signed content |
| T29 | Supply chain through the update path: whoever can publish an update can read all future chats and mail (the update changes the JavaScript users run) | The updater only installs tags signed by a key in a dedicated keyring, only as fast-forwards, over a clean checkout, after an encrypted backup, with a health check and rollback. The Docker socket never enters a container. Fetches go into private refs | Whoever holds the release signing key can still publish. Rolling back does not undo migrations. The SSH signing variant is untested here |

| T30 | A hostile server replays an old edit or reaction ciphertext to undo a later edit | Every event has a unique id inside the signed payload; the client ignores any second copy of an id (found in the 2026-11 audit, fixed, browser test proves it) | The server can still drop or delay messages; a replay of an event whose original has already expired cannot be recognised |
| T31 | One account fills the disk with attachments or sent mail | Per-account storage quotas (50 MiB of attachments, 100 MiB of sent mail by default), per-file and per-request size limits, daily rate limits | Many accounts (each costs a proof of work and counts against the global registration budget) can still add up; monitor disk space |
| T32 | A user's passphrase-protected private key stored on the server is guessed offline by someone with the database | The feature is off unless the operator enables `TORMAIL_ALLOW_SERVER_KEY_BACKUP`, then opt-in per user with a warning; keys use Argon2 S2K where the browser supports it | If enabled, weak passphrases can be cracked offline |

## 9. A compromised or malicious server (what browser-side encryption does and does not stop)

Tor-Mail's encryption runs in JavaScript **that the server delivers**. If an attacker controls the server, or the
operator turns hostile, they control that JavaScript. This is the central limit of any web-delivered end-to-end
encryption, and we do not claim otherwise.

| Attack by a compromised server | Prevented? | Notes |
|---|---|---|
| Read stored messages and attachments | **Prevented** | The database holds ciphertext only. Keys never leave the browser (unless the opt-in server key backup is enabled). |
| Serve modified JavaScript that steals passphrases, keys or plaintext | **Not prevented** | Users who unlock their key in a tampered page lose everything. Partial help: `/.well-known/assets.json` publishes file hashes so a careful person can compare what is served with the released source, but a normal user will not, and a hostile server can serve different hashes to different people. |
| Capture plaintext before encryption or after decryption | **Not prevented** | Same cause as above. |
| Replace a user's public key with the attacker's | **Detected** | The browser pins each contact's key and shows a key-change warning. Users who have compared fingerprints out of band are protected; users who ignore the warning are not. A first contact is trusted on first use. |
| Add a rogue account to a group | **Detected, not prevented** | Members see a notice when the member list changes. The server controls the list, so it can add a real account; messages are then encrypted to it. |
| Drop, delay or reorder messages | **Not prevented** | Per-chat sequence numbers show gaps only in some cases. Duplicates and replays of edits and reactions are ignored (T30). |
| Forge a message from a user | **Prevented** | Messages are signed by the sender's key; the client shows invalid or unverified signatures and a sender mismatch. |
| Change encryption settings or downgrade | **Prevented for messages** | The client picks algorithms and always encrypts and signs; it never accepts plaintext chat or mail. A tampered client could, see above. |
| Read who talks to whom, when, and how much | **Not prevented** | Metadata is visible to the operator (see the privacy page). |
| Replace a signed update | **Prevented** | The updater installs only fast-forward tags signed by a key held on the server's keyring. If the signing key is stolen, this fails completely. |
| Keep an old key's data after the user rotates it | **Not prevented** | Old ciphertext stays until deleted; there is no forward secrecy. |

What would improve this, and has **not** been built: reproducible builds with independent verification of the
delivered JavaScript, a browser extension or native client that pins the code, key transparency logs, and mandatory
out-of-band fingerprint verification for groups.


## 10. Attacker classes (production assessment)

"Tested" means an automated test in this repository exercises it; "design" means it follows from the architecture but no test proves it; "not covered" means we do not defend against it.

| Attacker | What they get | What they do **not** get | Evidence |
|---|---|---|---|
| **Passive network observer** (ISP, Tor exit not involved because onion service) | That the user talks to Tor; traffic volume/timing patterns | Content, who the user talks to (Tor + onion), the server's location | design (Tor); not tested here |
| **Active network attacker** | Can drop/delay traffic | Content; cannot inject (Tor onion authenticates the service key) | design |
| **Unauthorized / other registered user** | Own data only; public keys of others (public by design); existence of usernames | Anyone else's chats, mail, blobs, sessions | tested: `test_chat.py` isolation tests, `test_route_sweep.py`, `test_admin.py` |
| **Removed group member** | Everything they already received; the group's ciphertext if they somehow obtained it | Any message sent after removal: it is encrypted to the remaining members' keys only | tested: e2e `test_removed_member_cannot_decrypt_later_messages_even_with_the_stored_ciphertext` (real OpenPGP; a current member decrypts the same ciphertext, the removed one cannot). **They keep old messages**; no forward secrecy |
| **Operator/admin (honest, using the dashboard or CLI)** | Counts, health, account list (names, created/last-login, suspended), security-event categories | Messages, subjects, files, keys, contact lists, membership of chats: no endpoint returns them | tested: `test_admin.py` (admin gets 404 on others' chats/blobs/mail; no admin response contains content or key fields) |
| **Database-only attacker or stolen backup** | Usernames, Argon2id hashes, public keys, chat membership, sizes and timestamps | Plaintext or private keys: not stored; backups are additionally age-encrypted | tested: `test_zero_access.py` (every text/binary column classified; non-OpenPGP content rejected), `test_backup_restore.py`, e2e `test_server_never_sees_chat_plaintext`. Password hashes are offline-crackable if the password is weak |
| **Log reader** | Event names and counters | Content, usernames, passwords, IPs, ciphertext, exception messages | tested: `test_zero_access.py::test_logs_never_contain...`, `test_auth.py::test_logs_contain_no_secrets` |
| **Malicious server operator who modifies the code** | Everything, eventually: can serve JavaScript that steals keys/passphrases or reads plaintext | — | **not covered.** Browser E2EE trusts the code the server delivers. Mitigations only partial: the signed updater, `/.well-known/assets.json` hashes that auditors can compare, and users running their own instance |
| **Malicious server that does not change the code** | Metadata; can withhold or reorder messages; can try to add a member | Plaintext; cannot forge a signed message; cannot add a member silently | tested: replayed edit ignored (e2e); server-added group member produces a warning in every other member's browser (e2e `test_member_slipped_in_by_the_server...`, mutation-checked). Limits: a *removed* member re-added using an old roster is not flagged; 1:1 key substitution is caught only by key pinning + fingerprint comparison |
| **Compromised user device / malware / shoulder surfer** | Everything that user can read | — | **not covered** (the 15-minute idle lock limits only unattended access) |
| **Compromised update channel / maintainer account** | Can ship malicious code to every operator | — | partially mitigated: signed tags required by `scripts/update.sh`; the signature check against real SSH-signed tags has not been exercised on a real host |
| **Traffic-analysis / global adversary** | Timing correlation | — | **not covered** (Tor's own limits) |
| **Denial of service** | Can exhaust capacity | — | partial: rate limits, body caps, bounded pool, load shedding with 503. Measured ceiling in `docs/LOAD_TEST.md` is low |

### Metadata the operator can see (complete list)
Account names; registration and last-login times; which accounts share a chat and each member's role; chat creation and last-activity times; per-message sender, send time, size and sequence number; per-chat read positions (so who read up to where); disappearing-message timers; attachment sizes and upload times; public keys and fingerprints; mail recipients' usernames, send times and sizes (subjects and bodies are ciphertext). Not stored: IP addresses, User-Agents, message text, group titles, file names or types (inside the encrypted payload).
