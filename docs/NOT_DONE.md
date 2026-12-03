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
  The open sent-mail view does not refresh by itself (reload it). Deleting a message does not delete the other server's copy;
  read receipts, typing and presence are deliberately not federated.
- Rotation statements are exchanged by hand (CLI), not automatically; lost-key recovery = revoke and re-add.
- Optional peer discovery (suggestions from trusted peers) is design only; trust is always manual.
- Chat attachments: max 3 per message to another server; mail has no attachments.
- Remote key authenticity rests on the remote server + first-use pinning + people comparing fingerprints.

## Admin panel and advanced email/chat prompt
- Mail: labels (names would be user content; needs an encrypted-per-user design, not a plain server column), threading/conversations, scheduled send, undo send.
- Mail search exists but is in-browser only: it matches sender, subject and body of messages already loaded and decrypted in the session. The server cannot search ciphertext, so older unloaded mail is not searched.
- Chat: folders, scheduled messages, message forwarding.
- Groups: descriptions, avatars, fine-grained permissions, invitations.
- Contacts book and global (local, in-browser) search.
- Keys: revocation, encrypted key backup, extra rotation tools.
- Alerts: push/email notifications. MFA for ordinary users (admins have TOTP). Admin TOTP secret is stored unencrypted in the database.

## Security / scale prompts
- Independent security audit; reproducible client builds; stronger protection against a malicious server shipping altered JavaScript (E2EE can be defeated that way).
- Object storage for attachments, PgBouncer, multi-instance load test, Locust/k6 suite, transactional outbox beyond federation, cheaper `list_chats` last-message queries.
- No forward secrecy; operators can see metadata (who writes to whom, sizes, times); Tor hides locations, not that.
