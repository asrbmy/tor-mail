# Federated groups: design for safe membership changes (draft, no code written)

**Status: a proposal for review. Decisions so far (user, 7 Dec 2026): a single home server is accepted. Implementation has started with step 1 of section 10 only: `app/static/js/roster.js` (pure statement and chain checks, not used by the app yet) with tests in `tests/js/roster_test.js`. Everything else in this file is unimplemented.** It has not been reviewed by a cryptographer. Per the project rules it is
written before any code, and implementation should not start until the open questions in section 11 are settled and, ideally, someone
independent has read it. It claims no anonymity, and it does not promise more than the limits in section 9.

## 1. The problem
Groups today live on one server. Federation (docs/FEDERATION.md) carries one-to-one mail and chat between trusted servers. A *federated group* has members
on several servers. The hard part is what happens when membership changes (a member removed, a member leaves, an admin changes, a whole server is
dropped), because no single server can be trusted to enforce it for people on other servers.

## 2. How the existing encryption works (this decides everything)
There is **no shared group key**. For every message the sender's browser encrypts the content to the public keys of *each current member* (OpenPGP
multi-recipient) and signs it. So there is nothing to "rotate" in the MLS/Signal-sender-key sense. Removing someone means one thing: **senders stop
including that person's key in later messages.** Consequences, which I state as the guarantees this design can and cannot give:
- A removed member cannot read messages encrypted after the senders learned of the removal, **whatever their own server does**. Security of removal does
  not depend on the removed person's server cooperating, because it is enforced by who the sender encrypts to.
- A removed member keeps everything they already received. Nothing can recall it.
- Messages sent concurrently with the removal (by senders who had not yet seen it) may still be readable by the removed member. The window is the
  time it takes the sender to learn the new roster.
- There is no forward secrecy and no post-compromise security: if a member's private key is stolen, all past messages encrypted to it are readable.
  (MLS, RFC 9420, is the standard way to get those properties. It is not used here because it needs a delivery service, key packages and a vetted browser
  implementation; adopting it would be a separate project. I am not inventing a replacement.)

## 3. Group identity and the roster statement
- A group has a random 128-bit `group_id` chosen by the creating admin's browser, plus a **home server** (the creator's server).
- Membership is a chain of **roster statements**, each created and signed in an admin's browser (OpenPGP signature, like today's local roster):
  `{ v:1, group_id, epoch (integer, starts at 1), prev (SHA-256 of the previous statement, empty for epoch 1), members: [ {address, fingerprint, role} ], created }`.
- The statement is **encrypted to the members** (so servers store an opaque blob) and signed by an admin who was an admin in the previous epoch
  (epoch 1: the creator). Clients verify: signature valid, signer was an admin in `prev`, `epoch = prev.epoch + 1`, `prev` hash matches.
- A server cannot forge or alter membership: it has no admin key. It can withhold, delay or replay statements; section 6 deals with that.

## 4. Who orders changes: the home server (single writer)
Two admins on different servers changing membership at the same time would fork the chain. To avoid that, **all changes go through the home server**,
which accepts a new statement only if its `prev` is its current head (else `409`, the admin's client refetches and retries). This is the same
optimistic-concurrency rule used for local groups (`members_version`).
- Cost: if the home server is offline, membership cannot change. Messages keep flowing.
- A malicious home server can still show different heads to different servers (equivocation). Detection: every group message carries `(epoch, hash of that
  statement)` inside the signed, encrypted body. A client that sees two different hashes for one epoch shows "this group's membership has split: do not trust it"
  and stops sending. Detection, not prevention.
- Home transfer (the creator's server leaves) is **not designed here**; for now a group dies with its home server, and members can start a new group.

## 5. Sending, delivery and what each server learns
- Sender's browser fetches the current statement, encrypts one message to every member's key (it checks each remote key against its pin and warns on change exactly
  as for one-to-one federation), signs it, and binds it to `fedgroup:<group_id>:<epoch>` instead of a chat id so it cannot be replayed into another group.
- The sender's server delivers **once per destination server** (not once per person): one signed federation request (`POST /federation/v1/group-message`) through the
  existing durable queue, retries and receipts. Each destination server hands the same ciphertext to its local members. Messages are deduplicated by
  `(group_id, sender address, client_id)`.
- Each server assigns its own local sequence numbers; there is no global order across servers. Display order uses the sender's signed timestamp with the local
  arrival order as a tie-break. Out-of-order or late messages are shown as they arrive.
- Observability (unavoidable): every server in the group learns the `group_id`, that the group includes the *servers* it fan-outs to, the sender address, message
  sizes and times, and which of *its own* users are in it. It does **not** learn the member list of other servers, the title, description or roster contents (encrypted
  to members). The sender's server learns which servers have members, because it delivers to them.
- Size: one message holds one encrypted session key per recipient, so size grows linearly with membership. Initial limits: 50 members, 8 servers.

## 6. Removal, leaving, joining, dropping a server
**Remove or leave.** An admin's browser signs epoch N+1 without the person (a member leaving asks an admin's client, or the home server marks them
"leaving" until an admin signs; a leaver can always stop reading on their own side). The home server stores and pushes the statement to every server in the group
(`POST /federation/v1/group-roster`, signed like any federation request; retried durably). Each server hands it to its local members, whose clients verify it and
use it for all later sends. Effects:
1. New messages are not encrypted to the removed person: cryptographic cut-off, independent of any server (section 2).
2. The removed person's server stops delivering new group messages to them (courtesy, not a security boundary).
3. **Rollback protection.** A hostile server could serve a client an *older* statement to keep a removed member in. Each client keeps the highest `(group_id, epoch, hash)`
   it has seen in the encrypted per-user document it already has (like contacts), and refuses a lower epoch or a different hash at the same epoch. This protects after first
   sight; a server that lies on the very first fetch cannot be caught (first use trust, as with key pinning).
4. Senders compare the `epoch` they used with the head they later see; a message sent at an older epoch than a removal is shown as "sent before the removal was seen".

**Joining (invitation).** Reuses the invitation design from the local-group work: an admin's browser signs a pending epoch N+1 that includes the invitee; the invitation
travels to the invitee's server (federation request), the invitee accepts or declines, and the pending statement is committed through the home server only if the head is
still N, otherwise it is void and must be re-issued. New members read only messages sent after they joined: they are not in the earlier recipient sets. Joiners are shown the
member list only after accepting.

**A server is dropped.** If an operator blocks or revokes a peer, their *own* users stop sending to it and stop receiving from it. Members on that server stay in the roster
until an admin removes them; admins are warned "N members are on a server you no longer trust". Clients do not silently drop members from recipient sets: that would
let a hostile server shrink the group invisibly. A dropped server's users still hold what they received.

**Key changes.** A member's changed key is handled as today (warning and explicit acceptance); a revoked key is excluded and the member is shown as "needs a new key".

## 7. Limits and abuse controls
Only trusted servers can send group traffic. Per-server hourly caps on group messages, roster updates and invitations; maximum 20 open invitations per group; invitations
expire after 7 days; invitations to a user who set "invitations only" are the only way in. A server that floods is rate-limited and the operator sees it in the queue view. Group
creation to remote members requires that the creator's server trusts each remote server (the same trust workflow as mail).

## 8. Attack walk-through
| Attacker | Can do | Cannot do |
|---|---|---|
| Removed member | read what they already have; read messages sent concurrently with the removal | read messages sent after senders saw the new epoch |
| Removed member's server | keep delivering old items to them; refuse to hand over the removal | decrypt later messages for them (not encrypted to their key) |
| Remote server of another member | see group id, sizes, times, its own users, sender addresses | read content; see other servers' members; add or remove anyone |
| Sender's server | withhold or delay a roster update; serve an old roster once to a client that has never seen the group | forge an admin signature; rollback a client that has seen a newer epoch |
| Home server | refuse changes (availability); equivocate between servers | forge membership; go undetected once two clients compare `(epoch, hash)` |
| Network (Tor exit etc.) | nothing beyond what Tor already limits: traffic is onion to onion | |
| Replay of an old group message | be dropped by dedup | be accepted in another group (bound to `group_id`/epoch) |
Not covered: a compromised member browser (it has the plaintext), a member leaking, traffic analysis by all participating operators colluding.

## 9. What this still does not give
No forward secrecy or post-compromise security; ex-members keep history; a race window at removal; every participating server sees group-level metadata; a dead home server
freezes membership; no home transfer; no admin recovery if all admins lose keys. These must be written in the user-facing text before launch.

## 10. Implementation plan (only after the review in section 11)
1. **DONE (not yet used by the app):** pure-JS statement library (`roster.js`: build, validate, chain verification, rollback pin, fork detection, message binding) tested under Node with real OpenPGP signatures: forged signer, non-admin signer, signer/claim mismatch, skipped/replayed epochs, wrong prev, tampered history, wrong group, limits, rollback, fork. Three deliberately broken variants of the code were checked to make the tests fail. Not done in step 1: encoding of statements in the per-user document pin store, and any server or UI part.
2. Server tables: `fed_groups(group_id, home, head_epoch, head_hash, statement blob)`, `fed_group_members(group_id, local_user_id)`; no member addresses in plaintext.
3. Federation endpoints `group-roster` and `group-message`, reusing the signed request, receipt and durable job machinery; two- and three-server tests over the fake Tor,
   including offline server catch-up, removal during in-flight messages, rollback attempt, fork detection, replay across groups.
4. Browser UI: warnings for split groups, unseen-removal windows, dropped servers.
5. Docs and user-facing limits, then the independent review of the whole thing.

## 11. Open questions (answers needed before code)
1. ~~Is a single home server acceptable?~~ **Answered: yes.**
2. Is the 50-member / 8-server limit right for the intended use?
3. Should leaving require an admin signature, or may the server mark a leaver immediately (weaker: the leaver's own key is still in recipient sets until an admin signs)?
4. Is first-use trust for the initial roster acceptable, or must the group be created with an out-of-band fingerprint check of remote members?
5. Who reviews the statement format and the chain verification code? That should not be me alone.
