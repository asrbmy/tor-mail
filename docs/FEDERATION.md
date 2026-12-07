# Tor-Mail Federation Protocol, version 1 (draft)

**Status: identity, addressing, request signing, trust, one-to-one email-style delivery (endpoint, durable queue, retries) are
implemented and tested between two real server processes through a *fake* Tor (a SOCKS5 test proxy), including two browsers writing,
reading and replying across the two servers. Nothing has run over the real Tor network, and everything marked *planned* is design only.**

Federation is optional and off by default (`TORMAIL_FEDERATION_ENABLED=false`). A standalone server behaves exactly as before.

## 1. Goals and non-goals
- Independently run Tor-Mail servers exchange end-to-end encrypted messages. No central server or directory is required.
- Servers see only ciphertext. Federation adds no key that can decrypt anything (no master key, no admin key).
- Not goals: anonymity beyond what Tor provides, hiding who talks to whom from the two operators involved, forward secrecy.

## 2. Addresses (implemented: `app/federation/address.py`)
`username@<56 base32 chars>.onion`, lower-case. The server part must be a valid v3 onion address *including its checksum*;
subdomains, ports, paths, whitespace, IPs, hostnames and non-ASCII are rejected. `name@<our own onion>` is the same as local `name`.
A remote address is always shown with its server part, so local and remote users cannot be confused in the UI (UI: *planned*).

## 3. Server identity (implemented: `identity.py`)
Each server has an **Ed25519 signing key**, separate from Tor's onion key and from every user's OpenPGP key. The private key is a
0600 PEM file (`TORMAIL_FEDERATION_KEY_PATH`), never in the database. Create it with `python -m scripts.federation init`.
The **fingerprint** is the SHA-256 of the raw public key (grouped hex). Operators compare fingerprints out of band.
**Backup:** copy the key file with your other secrets; losing it means a new identity that peers must re-verify.

## 4. Trust and discovery (implemented: `trust.py`, admin API and the Federation section of the admin panel)
1. Operator adds a peer: onion address + public key obtained out of band -> status `pending`.
2. A second step approves it and must repeat the fingerprint verified with the peer's operator -> `trusted`.
3. Only `trusted` servers may call us. `pending`, `blocked`, `revoked` and unknown senders are indistinguishable to the caller.
4. `block` and `revoke` are immediate. A revoked or blocked server is not re-approved in place; the owner adds it again with the freshly supplied key (back to `pending`) and approves it again.
Only the **owner** role may change trust (password re-entered each time, every action audited); owner, security and operator roles may view peers and the queue.
A server answering at an onion address is never trusted by that fact. Optional future discovery (peer lists published by servers
you already trust) may *suggest* servers; it never grants trust.

## 5. Key rotation and revocation (implemented in `trust.py`)
A server rotates by publishing a **rotation statement**: the new public key signed by the *old* key, bound to its onion address.
A peer switches its pin only if the currently pinned key signed it. Otherwise the change is refused and audited. If the old key
is lost or stolen, there is no automatic path: the peer's operator revokes the server and re-adds it after verifying the new
fingerprint out of band.

**Automatic delivery.** `python -m scripts.federation rotate FILE` makes the new key, keeps the old key file, writes the statement to FILE and
queues it (`federation_rotations`) for every *trusted* peer. After the restart the server sends it to each peer at `POST /federation/v1/rotation`
over Tor and retries with back-off (up to `TORMAIL_FEDERATION_MAX_ATTEMPTS`) until the peer answers. This endpoint is the one federation
request that is not signed with the sender's server key: after a rotation that key is not yet accepted by the peer, and the statement proves
itself, because only the key the peer has pinned can have signed it. Unknown, pending, revoked, malformed, oversized or wrongly signed statements all
get the same `422 refused`; the endpoint is rate-limited (120 per hour in total). A retry after a lost answer is answered `accepted` without changing anything, and an old
statement cannot move a pin that has already moved on. `python -m scripts.federation rotation-status` shows `delivered`, `queued`, `refused` or `dead` per peer.
Until a peer has accepted, it refuses our other requests (they carry the new signature) and our queued messages wait and retry. Handing the file to an operator
and using `accept` still works. Lost or stolen old key: still no automatic path (revoke and re-add after checking the fingerprint another way).

## 6. Request authentication (implemented: `signing.py`)
Every server-to-server request carries `X-TM-Server`, `X-TM-Time`, `X-TM-Request-Id`, `X-TM-Signature`. The signature covers
`TM-FED-1 \n METHOD \n path \n sender-onion \n recipient-onion \n unix-time \n request-id \n sha256(body)`.
- Tampering with method, path, body or timestamp invalidates the signature.
- Naming the **recipient** inside the signature stops a request captured at one server being replayed at another.
- Clock skew over 300 s is refused. Request ids are remembered (`federation_nonces`, purged after 15 min) and a reused id is a replay.
- Failures return short fixed codes (`malformed`, `stale`, `unauthorized`), never details.
This authenticates *servers*. It is unrelated to end-to-end message encryption, which stays with the users' OpenPGP keys.

## 7. Message delivery (implemented for one-to-one email-style mail)
Client encrypts for the recipient's **verified** key (sign-then-encrypt, as today) -> server A stores ciphertext and a durable
delivery job -> worker POSTs `/federation/v1/deliver` over Tor (SOCKS) -> server B verifies the signature, checks the recipient
exists, stores ciphertext, answers with an acknowledgment -> only then is the job `delivered`. Retries use exponential backoff with a
cap and a dead-letter state; delivery is idempotent on a message id so duplicates are dropped; one slow peer has its own queue and
never blocks others. Outbound requests only go to `trusted` peers' validated onion addresses through Tor; there is no clearnet path.
Implemented: `POST /federation/v1/deliver` body `{v, message_id, sender, recipients[], ciphertext}`; the answer is
`{"results": {name: accepted|unknown|no_key}}` and is **signed** (the sender rejects an unsigned or wrongly signed acknowledgment,
`bad_ack`). The receiver stores the message with `remote_sender = sender@<signing server>`, so a remote server can never appear as a
local user. Duplicates (same sender server + message id) get the stored answer. Retries: 30 s base, doubling, capped at 6 h, 12
attempts, then `dead`; 400/404/413/422 answers are permanent. A peer that fails stops its own batch for that cycle; other peers continue.
Revealing `unknown` to a *trusted* peer tells that operator which usernames exist; this is an accepted trade-off for delivery status.
In the browser, `POST /api/messages` answers `queued` (with `queued_for`) for remote recipients: the UI says *Queued*, never *Delivered*,
because delivery is only known once the peer's signed acknowledgment arrives. The sender's Sent view and chat bubbles then show the per-recipient state (waiting, retrying, delivered to their server, not accepted, failed); only the sending
server has this information, so recipients never see it. The signed message carries the sender as `name@server.onion` when any recipient is remote.

## 8. Key discovery (implemented, including browser pinning)
`GET /federation/v1/users/{name}/key` (signed request, signed answer) returns the public OpenPGP key and its fingerprint; unknown, suspended
and keyless users all answer 404. The browser asks its own server with `GET /api/users/name@server.onion/key`; the reply is marked
`remote: true` and carries the remote server's fingerprint. Lookups work only for trusted servers and are rate limited per local user. The client
pins the key on first use under the full address (TOFU, same as for local users) and refuses a changed key until the user agrees. Reading a message from a
remote sender triggers a lookup through your own server over Tor, so opening mail from remote senders is slower and tells your server which remote
senders you read. A message from another server is labelled *From another server*; until you compare fingerprints, that server vouches for the key. A server could lie about a key; fingerprint verification between people is the defence.

## 9. Chat (one-to-one implemented), attachments and groups (planned)
**One-to-one chat across servers is implemented** (`POST /federation/v1/chat`, same signing, receipts, durable queue and retries as mail). A chat with
`name@server.onion` is a direct chat with one local member and a remote party; each server keeps its own copy. The browser binds every signed
message to the two sorted full addresses (`fed:a|b`) instead of the chat id, because the two servers give the conversation different ids; a message
copied into another conversation fails that check. The sender is written as `name@server.onion` in the signed contents. A remote message arrives with
`sender = name@server.onion` and wakes the recipient's open chat connections. Edits, replies and reactions are ordinary encrypted messages, so they travel too.
**Not federated:** read receipts and typing/presence (deliberately: they would leak when you are online), deleting a message on the other
server (your own copy is removed; the other server's copy stays), disappearing-message timers beyond a
best-effort `ttl` hint that the receiving server clamps to its own choices, and groups.
**Chat attachments are implemented**: each attachment is encrypted in the browser to both parties' keys, uploaded to the peer as its own signed request
(`POST /federation/v1/blobs/{id}`, raw OpenPGP bytes, staged and idempotent), and only then is the chat message sent; the receiving server keeps the
sender's blob id so the signed message resolves. Limits: 3 attachments per message to another server, the usual per-file size cap, 50 staged
blobs per sending server, a per-server hourly rate, and staged rows unclaimed after an hour are purged. If the message names an attachment that did not arrive,
the peer answers `409 missing_blob` and the sender retries the whole job. Mail has no attachments at all (messages are one encrypted text body). **Federated groups are a
later phase** (design for review: docs/FEDERATED_GROUPS_DESIGN.md; no code). The current group encryption has no membership-change rekeying across servers, so a removed remote member could not
be reliably cut off. One-to-one federation comes first.

## 10. Versioning and errors
Paths are under `/federation/v1/`. Unknown major versions get `404`. Errors are JSON `{ "error": "<code>" }` with fixed codes.

## 11. What each side can observe
Server A sees: who its users write to (the remote address), message sizes and times. Server B sees: that a trusted server delivered
to one of its users, with size and time. Each operator sees their own users' correspondents. Tor hides network locations, not this
metadata. Federation does not make anything anonymous.

## 12. Current limitations
No admin UI/API for trust or the queue (trust is set in code or the database), no key-discovery endpoint, no UI for remote addresses, no
chat/attachment/group federation, no test over real Tor, no independent review.

## 13. Deploying federation (optional; **not yet run with Docker or real Tor**)
The files exist and their structure is tested (`tests/test_deployment_config.py`), but I have not started this stack with Docker or
connected it to the real Tor network. Treat the first deployment as a trial and check it with `scripts/check_exposure.sh`.

1. Start the standalone stack once and read your onion address: `docker compose exec tor cat /var/lib/tor/tormail/hostname`.
2. Put it in `.env` as `TORMAIL_FEDERATION_ONION=<address>.onion`.
3. Create the identity key (refuses to overwrite): `docker compose -f docker-compose.yml -f docker-compose.federation.yml run --rm app python -m scripts.federation init`.
   It prints the public key and fingerprint. Send the onion address, public key and fingerprint to the other operator over a channel you trust.
4. Start with the overlay: `docker compose -f docker-compose.yml -f docker-compose.federation.yml up -d --build`.
5. In Admin > Federation (owner role) add the other server with the key they sent you, compare the fingerprint with them, then approve it by typing it.

What the overlay changes: Tor gets a SOCKS port that exists only on a new internal network (`torproxy`) shared by Tor and the app, restricted to
`.onion` destinations (`OnionTrafficOnly`). The app still has no route to the internet and still publishes no host port. The app code can only build
URLs from validated onion addresses and never follows redirects.

**Turning federation off:** start with `docker-compose.yml` alone. Queued jobs stay in the database and resume if you enable it again; users
cannot send to remote addresses meanwhile. **Blocking one server:** Admin > Federation > Block (immediate).

## 14. Operations
- **Health:** Admin > Health shows a *Federation* row: `down` if the delivery worker is not running or Tor's SOCKS port is unreachable, `degraded`
  if any message is `dead` (undeliverable after 12 attempts), otherwise `ok`. It is a real check of those two things, not of the remote servers.
- **Logs:** federation logs hold event names only (no addresses, no content). Request ids are stored for replay protection and purged after 15 minutes.
- **Backup:** the database backup covers peers, queue and receipts. The identity key lives in the `fedkeys` volume and is **not** in the database:
  back it up with your other secrets (encrypted). If you lose it you get a new identity and every peer has to re-verify you.
- **Rotating this server's identity key:** `python -m scripts.federation rotate statement.json` creates a new key, keeps the old one (0600, renamed
  `.old-<fingerprint>`) and writes a statement signed by the old key. Give the file to every peer operator; each runs
  `python -m scripts.federation accept <your-onion> statement.json`, which switches their pin only if the key they pinned signed it (a forged or
  wrongly signed statement is refused and audited). Do this *before* restarting with the new key, or peers will refuse you until they accept.
  There is no automatic delivery of statements between servers, so each peer must be told. If the old key is lost or stolen, every peer must
  revoke you and add you again after verifying the new fingerprint out of band.
- **Delivery queue:** Admin > Federation shows jobs; the owner can *Retry failed* (fresh attempts) or *Forget failed* (the senders keep their own copies).
- **Revoking a server:** Admin > Federation > Revoke trust. Effective immediately; its requests then fail like those of an unknown server.
