# What is NOT built or NOT verified

Written so nobody (including the operator) assumes more than exists. Tor-Mail is **not** production-ready and has had **no independent audit**.

## Never run for real
- Docker Compose stack (standalone and federation overlay), real Tor onion services, the systemd units, SSH-signed update flow: files exist, structure is
  tested, but none has been started end to end here.
- Federation has only run between two local server processes through a *fake* Tor (a test SOCKS5 proxy). Not over real Tor.
- The delivery worker's row locking (`FOR UPDATE SKIP LOCKED`) is only exercised on SQLite in the federation tests.
- Semgrep scan never finished; OpenPGP.js advisory re-check not repeated; no load/Tor-throughput tests; scaling numbers beyond one small VM are derived, not measured.

## Federation (docs/FEDERATION.md)
- Federated **groups**: not built. A design for review is in docs/FEDERATED_GROUPS_DESIGN.md (no code until its open questions are answered and it has been read by someone independent).
- Delivery state is shown to the sender (queued / retrying / delivered to their server / not accepted / failed). "Delivered" means the other server stored it, never that it was read.
  An opened sent message re-checks its delivery state every 8 s while a remote recipient is pending (reloading locks the key, so it should not be needed). Deleting a message does not delete the other server's copy;
  read receipts, typing and presence are deliberately not federated.
- Rotation statements are now delivered automatically to trusted peers (see FEDERATION.md §5; tested with fake Tor only). Lost or stolen old key: no automatic path, revoke and re-add. A peer that is offline for longer than the retry window (12 attempts, back-off capped at 6 h) ends up `dead` in `rotation-status`; use `accept` by hand for it.
- Optional peer discovery (suggestions from trusted peers) is design only; trust is always manual.
- Chat attachments: max 3 per message to another server; mail has no attachments.
- Remote key authenticity rests on the remote server + first-use pinning + people comparing fingerprints.

## Admin panel and advanced email/chat prompt
- Mail: threading is partial (see below).
- Mail search exists but is in-browser only: it matches sender, subject and body of messages already loaded and decrypted in the session. The server cannot search ciphertext, so older unloaded mail is not searched.
- Groups: descriptions, avatars, fine-grained permissions, invitations.
- Alerts: push/email notifications. MFA for ordinary users (admins have TOTP). Admin TOTP secrets are sealed with a key derived from TORMAIL_SECRET_KEY (stops database-only leaks; not full server compromise; key rotation requires re-enrolling).

## Security / scale prompts
- Independent security audit; reproducible client builds; stronger protection against a malicious server shipping altered JavaScript (E2EE can be defeated that way).
- Object storage for attachments, multi-instance load test, measured PgBouncer/Locust/k6 results, transactional outbox beyond federation.
- No forward secrecy; operators can see metadata (who writes to whom, sizes, times); Tor hides locations, not that.

## Labels (built, with limits)
Labels are one document per user, encrypted and signed in the browser to the user's own key (`mail_labels`: owner, ciphertext, size, version, time). The server cannot read label names or which message carries them, and stale saves from a second tab are refused (409) and retried by the client. Limits: labels are applied to messages in Inbox/Archive/Starred/Important/Spam views only; at most 50 labels, 30 characters each, 5000 labelled messages; label assignments for messages that were later deleted are not cleaned up; the server still sees how often and how large the document changes; labels work only while the key is unlocked and are not shared with other devices' offline state beyond the stored document; no per-label counts in the sidebar.

## Threading (built, partial)
New messages carry a random 128-bit conversation id inside the signed, encrypted payload; replies made with the Reply button keep it. The list has a "Group conversations" toggle (newest message per id, "N in conversation"), and an opened message has a "Show the rest of this conversation" button that decrypts the newest 50 messages of Inbox and of Sent in the browser and lists those with the same id, oldest first by server time. Limits: only the newest 50 of each of Inbox/Sent are scanned (older members are not found; Archive/Trash/Spam are not scanned); list grouping covers only messages already loaded in that folder; messages sent before this version, or replies typed as a new message, are not threaded (subjects are deliberately never used to guess); any participant can reuse an id, so the view can contain messages from anyone who knew it, each labelled with its own sender and signature state; actions on a grouped row apply to the message shown only; the grouping toggle is not remembered; the conversation view is a list of snippets, not a single merged reading page.

## Contacts (built, with limits)
One encrypted, signed document per user (`user_docs`, kind `contacts`; the same table will hold other encrypted per-user documents). The server sees owner, size, version and time, not names, addresses or notes. Limits: 500 contacts; the contacts list loads only while the key is unlocked; compose suggestions complete a whole address (browser datalist), not each entry of a comma-separated list; no import/export, groups of contacts or contact photos; no sync of "who has changed their key".

## Undo send and scheduled send (built, with limits)
**Undo send** is a hold in the browser tab (None / 5 / 10 / 20 / 30 s, default 10 s, remembered per browser): nothing is encrypted or sent until the window ends, Undo cancels it, and closing the tab during the window discards the message (it is not sent). It does not recall a message that has already been sent.
**Scheduled send** (`scheduled_mail`): the browser encrypts and signs the message at scheduling time; the server holds the finished ciphertext and a background thread (every 30 s, `TORMAIL_SCHEDULED_INTERVAL_SECONDS`) sends it through the normal send path at the chosen time. The server sees the recipients and the time, never the contents; the ciphertext is erased after sending. Limits: 1 minute to 30 days ahead, 20 pending per user; recipients' keys are those at scheduling time (a key change later is not re-checked); the "written" time inside the message is the scheduling time; if the server is down at the due time the message is sent when it is back up; send-rate limits apply at delivery (rate-limited messages retry up to 5 times, other failures are shown on the Scheduled page, not silently dropped); suspended accounts do not send; the worker is per process and uses a claim step, but multi-instance behaviour is not load-tested; finished rows are purged after 7 days.

## Key revocation, backup and rotation tools (built, with limits)
Encrypted key backup already existed (a passphrase-protected file you download, plus an optional copy on the server that the server cannot open). Added: **revocation**. The browser makes a revocation certificate (your public key re-exported with OpenPGP's own revocation signature); you can download one in advance and keep it apart, publish it later even without your key, or revoke at once (typed confirmation). The server then marks the key revoked, refuses to deliver new mail to it, refuses to ever re-activate it, and tells anyone looking it up "revoked" (HTTP 410) with the certificate. A contact's browser checks the certificate against the key it saved earlier and says whether it is genuine, so the server cannot invent a revocation; a certificate for a different key is refused before it is sent. Also added: key history (fingerprints with created/revoked dates) and a gentle "key is over a year old" note.
Limits: revocation protects against new mail going to a key you no longer control only for contacts on this server, and only if they ask the server (a server that wants to keep serving a stolen key can simply not say so; contacts who verified your fingerprint in person should check it again); a remote server's users are not told (federated lookups of a revoked user just say "no key"); the server cannot itself verify the certificate (clients do); revoking does not delete or re-encrypt old mail, which stays readable only with the old key's backup; if the new key has a different passphrase than the old one, the page cannot unlock both at once (use the same passphrase, or lock and unlock with the old one to read old mail); signatures on old mail from a revoked key may show as unverified; no automatic re-encryption of old mail to the new key; no scheduled reminders, only the page note.

## Global search (built, with limits)
The Search page looks through mail and chat at once, entirely in the browser: it decrypts and matches locally, and the words you type are never sent anywhere (a test checks that no request contains them). Scope is deliberately bounded: your newest 100 messages in each of Inbox, Sent, Archive and Spam, and, for your 40 most recent chats, the latest messages plus two older pages (about 120). Older mail and chat history is not searched; Trash and chat attachments' contents are not searched; results are capped at 100 and shown as snippets with the match marked; matching is plain case-insensitive substring (no stemming, no accents folding, no phrase or field operators); there is no saved or indexed search, so each search re-reads and re-decrypts, which takes longer the more you have; the key must be unlocked.

## Chat folders, forwarding, scheduled chat messages

- **Folders** are an encrypted per-user document (`chatfolders`), like contacts: the server cannot see folder names or which chats are in them. Folders are per user and not shared with other chat members.
- **Forwarding** is text only and sends a new message "Forwarded from NAME:" to another chat. Nothing proves the text was written by the original author; the receiver only knows that the forwarder sent it.
- **Scheduled chat messages** (`scheduled_chat`): encrypted and signed in the browser for the members at scheduling time; the server holds the ciphertext and the time, and sends it through the normal send path when due (same worker as scheduled mail). Text only (attachments are refused). If the people in the chat change before the due time, the message is not sent and is shown as failed, because it would reach the wrong people; write it again. A message scheduled for a moment when the server is down is sent when the server is back. Disappearing-message timers start at the sending time. Unit-tested on SQLite (and PostgreSQL) and browser-tested with a fake Tor; multi-instance behaviour is not load-tested.

## Group descriptions, pictures, permissions, invitations

- **Description and picture** live inside the group's encrypted details (with the title), signed by the admin who saved them; members ignore details that are not validly signed. The picture is cropped to 96x96 and re-encoded as JPEG in the browser (this drops hidden metadata), limited to about 12 KB, and shown through a `blob:` URL (the page policy does not allow `data:` images). Only JPEG data is accepted when reading. Any admin can replace them; there is no edit history.
- **Who can write** (`chats.send_policy`: everyone or only admins) is a plain server setting that the server enforces on every send, including scheduled messages and reactions. The server can see this setting (it is not message content). A compromised server could of course ignore it; it is a rule among honest members, not a cryptographic one: members' clients still encrypt to each other and nothing stops a malicious server from forwarding a member's message if that member's client sent it.
- **Invitations** (`chat_invites`): an admin invites a local user; the admin's browser encrypts the group details to the current members plus the invitee. The invitee sees only who invited them, accepts or declines, and on accept the server adds them and swaps in those details. If anyone joined or left in between, the invitation is void and must be sent again (otherwise the newcomer could not read the details, or a removed person could). Invitations lapse after 7 days; at most 20 open per group and 50 per person. Invited people read old messages? No: they only see messages from after they joined, like any added member.
- Users can switch on "only let people add me to groups by invitation": direct adding and group creation then refuse them with a message naming them. That reveals to admins that the person has this setting.
- Not done: invitations for people on other servers (groups are local only), invite links, roles beyond admin/member, a per-member "who can add people" setting (only admins add or invite).

## list_chats queries, PgBouncer, load-test scripts

- `list_chats` now runs a fixed number of queries (was one per chat for the latest message). Tested by counting queries on SQLite; **no timing was measured** and the window-function query has not been run through `EXPLAIN` on a large PostgreSQL table.
- PgBouncer: config (`deployment/pgbouncer/pgbouncer.ini`), compose overlay and `TORMAIL_DB_PGBOUNCER` mode are written and unit-tested for the settings only. **Never started with real PgBouncer**; the image is deliberately not chosen for you. See `docs/PGBOUNCER.md`.
- Locust (`loadtest/locustfile.py`) and k6 (`loadtest/k6.js`) are written and syntax-checked only; neither tool is installed here and neither was executed. There are no results from them.
