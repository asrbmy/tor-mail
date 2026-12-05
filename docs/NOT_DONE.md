# What is NOT built or NOT verified

Written so nobody (including the operator) assumes more than exists. Tor-Mail is **not** production-ready and has had **no independent audit**.

## Never run for real
- Docker Compose stack (standalone and federation overlay), real Tor onion services, the systemd units, SSH-signed update flow: files exist, structure is
  tested, but none has been started end to end here.
- Federation has only run between two local server processes through a *fake* Tor (a test SOCKS5 proxy). Not over real Tor.
- The delivery worker's row locking (`FOR UPDATE SKIP LOCKED`) is only exercised on SQLite in the federation tests.
- Semgrep scan never finished; OpenPGP.js advisory re-check not repeated; no load/Tor-throughput tests; scaling numbers beyond one small VM are derived, not measured.

## Federation (docs/FEDERATION.md)
- Federated **groups**: not built. Current group encryption cannot re-key across servers, so a removed remote member could not be reliably cut off.
- Delivery state is shown to the sender (queued / retrying / delivered to their server / not accepted / failed). "Delivered" means the other server stored it, never that it was read.
  An opened sent message re-checks its delivery state every 8 s while a remote recipient is pending (reloading locks the key, so it should not be needed). Deleting a message does not delete the other server's copy;
  read receipts, typing and presence are deliberately not federated.
- Rotation statements are exchanged by hand (CLI), not automatically; lost-key recovery = revoke and re-add.
- Optional peer discovery (suggestions from trusted peers) is design only; trust is always manual.
- Chat attachments: max 3 per message to another server; mail has no attachments.
- Remote key authenticity rests on the remote server + first-use pinning + people comparing fingerprints.

## Admin panel and advanced email/chat prompt
- Mail: threading is partial (see below).
- Mail search exists but is in-browser only: it matches sender, subject and body of messages already loaded and decrypted in the session. The server cannot search ciphertext, so older unloaded mail is not searched.
- Chat: folders, scheduled messages, message forwarding.
- Groups: descriptions, avatars, fine-grained permissions, invitations.
- Global (local, in-browser) search across mail and chat.
- Keys: revocation, encrypted key backup, extra rotation tools.
- Alerts: push/email notifications. MFA for ordinary users (admins have TOTP). Admin TOTP secrets are sealed with a key derived from TORMAIL_SECRET_KEY (stops database-only leaks; not full server compromise; key rotation requires re-enrolling).

## Security / scale prompts
- Independent security audit; reproducible client builds; stronger protection against a malicious server shipping altered JavaScript (E2EE can be defeated that way).
- Object storage for attachments, PgBouncer, multi-instance load test, Locust/k6 suite, transactional outbox beyond federation, cheaper `list_chats` last-message queries.
- No forward secrecy; operators can see metadata (who writes to whom, sizes, times); Tor hides locations, not that.

## Labels (built, with limits)
Labels are one document per user, encrypted and signed in the browser to the user's own key (`mail_labels`: owner, ciphertext, size, version, time). The server cannot read label names or which message carries them, and stale saves from a second tab are refused (409) and retried by the client. Limits: labels are applied to messages in Inbox/Archive/Starred/Important/Spam views only; at most 50 labels, 30 characters each, 5000 labelled messages; label assignments for messages that were later deleted are not cleaned up; the server still sees how often and how large the document changes; labels work only while the key is unlocked and are not shared with other devices' offline state beyond the stored document; no per-label counts in the sidebar.

## Threading (built, partial)
New messages carry a random 128-bit conversation id inside the signed, encrypted payload; replies made with the Reply button keep it. The list has a "Group conversations" toggle (newest message per id, "N in conversation"), and an opened message has a "Show the rest of this conversation" button that decrypts the newest 50 messages of Inbox and of Sent in the browser and lists those with the same id, oldest first by server time. Limits: only the newest 50 of each of Inbox/Sent are scanned (older members are not found; Archive/Trash/Spam are not scanned); list grouping covers only messages already loaded in that folder; messages sent before this version, or replies typed as a new message, are not threaded (subjects are deliberately never used to guess); any participant can reuse an id, so the view can contain messages from anyone who knew it, each labelled with its own sender and signature state; actions on a grouped row apply to the message shown only; the grouping toggle is not remembered; the conversation view is a list of snippets, not a single merged reading page.

## Contacts (built, with limits)
One encrypted, signed document per user (`user_docs`, kind `contacts`; the same table will hold other encrypted per-user documents). The server sees owner, size, version and time, not names, addresses or notes. Limits: 500 contacts; the contacts list loads only while the key is unlocked; compose suggestions complete a whole address (browser datalist), not each entry of a comma-separated list; no import/export, groups of contacts or contact photos; no sync of "who has changed their key".

## Undo send and scheduled send (built, with limits)
**Undo send** is a hold in the browser tab (None / 5 / 10 / 20 / 30 s, default 10 s, remembered per browser): nothing is encrypted or sent until the window ends, Undo cancels it, and closing the tab during the window discards the message (it is not sent). It does not recall a message that has already been sent.
**Scheduled send** (`scheduled_mail`): the browser encrypts and signs the message at scheduling time; the server holds the finished ciphertext and a background thread (every 30 s, `TORMAIL_SCHEDULED_INTERVAL_SECONDS`) sends it through the normal send path at the chosen time. The server sees the recipients and the time, never the contents; the ciphertext is erased after sending. Limits: 1 minute to 30 days ahead, 20 pending per user; recipients' keys are those at scheduling time (a key change later is not re-checked); the "written" time inside the message is the scheduling time; if the server is down at the due time the message is sent when it is back up; send-rate limits apply at delivery (rate-limited messages retry up to 5 times, other failures are shown on the Scheduled page, not silently dropped); suspended accounts do not send; the worker is per process and uses a claim step, but multi-instance behaviour is not load-tested; no scheduled chat messages yet; finished rows are purged after 7 days.
