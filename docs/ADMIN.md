# Administration

Administrators manage the service and accounts. They cannot read anyone's messages, files, keys or contact lists: the server only stores
OpenPGP ciphertext and there is no admin endpoint that returns content. `tests/test_admin.py` walks the admin API and fails if any response
contains content or key fields.

## Creating administrators
Only from the server shell, never from the web interface:

    docker compose exec app python -m scripts.admin promote alice owner      # owner | security | support | operator
    docker compose exec app python -m scripts.admin list
    docker compose exec app python -m scripts.admin demote alice

Non-administrators get `404` on `/api/admin/*` (the area is not advertised). An administrator without the needed permission gets `403` and the
attempt is written to the audit log.

## Permission matrix (enforced on the server, `app/services/admin.py: PERMISSIONS`)

| Permission | Owner | Security | Support | Operator |
|---|:-:|:-:|:-:|:-:|
| Dashboard, health | yes | yes | yes | yes |
| View users and account detail | yes | yes | yes | no |
| Suspend / restore account | yes | yes | yes | no |
| Sign an account out everywhere | yes | yes | no | no |
| Delete account | yes | no | no | no |
| Security events and summary | yes | yes | no | no |
| Audit log and its verification | yes | yes | no | no |
| Error list | yes | yes | no | yes |
| Delivery monitoring, backup status, release status | yes | no | no | yes |
| Registration switch | yes | no | no | no |
| List / remove administrators | yes | no | no | no |

The interface shows only the sections a role may use; that is a convenience. The server decides.
Safeguards: nobody can suspend or delete themselves or another administrator; the last owner cannot be removed.

## Account deletion: retention policy
Implemented once in `auth.purge_account`, used for self-deletion (with password) and operator deletion (owner, typed username).

* Removed: account row, public/encrypted keys, sessions, folders, the account's mailbox rows, chat memberships (remaining members get a new membership version).
* Kept as ciphertext only: messages the account **sent** stay readable by their recipients, and chat messages and attachments it sent stay in the chats, with the sender reference cleared.
* Messages left with no sender and no recipients are deleted.
* Nothing is decrypted or re-encrypted; the service cannot. Deleted accounts leave only a count in the dashboard (no name).
* Security events are kept 30 days (`scripts/purge.py`). The audit log is kept (it holds usernames of administrators and targets, no content).

## Audit log
Table `audit_log`: sequence, time, actor, actor role, action, target, result (`ok|denied|failed`), short note. The action vocabulary is fixed in code,
so free text and secrets cannot be recorded. Each row stores the hash of the previous row (SHA-256 over all fields), and a single `audit_head` row holds
the newest hash. `GET /api/admin/audit/verify` recomputes the chain and detects an edited row, a removed row in the middle, a reordered row and removal of the
newest rows. Recorded: administrator sign-in and failed sign-in, denied attempts, suspend/restore, deletion, session revocation, registration setting changes,
role removal/grant (CLI actor `server-cli`).

Limits: a database owner can rewrite the whole table and the head together. The chain proves tampering by anyone *without* that ability and by partial edits. To
defend against the database owner, copy the head hash off the server regularly (`GET /api/admin/audit/verify` returns it as `head`) and compare it later.

## Security events
Counters only (`security_events`): failed sign-ins, rate-limit hits, session revocations, server and database errors, deletions. High-volume kinds are folded into one row per minute with a count. No usernames, addresses, passwords or content.

## What the app cannot see (shown as "unknown", never "OK")
Tor service state, host backups, dependency vulnerabilities and update signature checks happen on the host. The host scripts write read-only status files
(`backup.json`, `release.json`, history `.jsonl`, optionally `tor.json`) into `TORMAIL_STATUS_DIR`; the app displays them.

## Delivery
There is no outbound delivery queue: a message is written in one transaction when sent, and a retry with the same `client_id` is de-duplicated by a unique constraint.
The delivery page therefore shows real numbers (stored messages, attachment bytes, expiry backlog, errors, latency) and states that nothing is "pending" by design.

## API
`GET /api/admin/{me,overview,health,delivery,backups,releases,users,users/{name},events,errors,security,audit,audit/verify,admins}`;
`POST /api/admin/users/{name}/{suspend,unsuspend,revoke-sessions,delete}`; `POST /api/admin/admins/{name}/remove`; `PUT /api/admin/settings/registration`.
All writes need the CSRF header.
