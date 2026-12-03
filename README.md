# Tor-Mail

**Private messaging and mail for people who reach each other over Tor.**

Tor-Mail is a self-hosted service that runs as a Tor onion service. It gives you a private inbox and real-time chats
(one-to-one and groups). Everything you write is encrypted in your own browser before it leaves your device, so the
server stores only encrypted data it cannot read.

> **Please read this first.** Tor-Mail is a closed system: you can message other Tor-Mail users, not Gmail or Outlook.
> It makes surveillance harder; it does **not** make you anonymous or unhackable. See [What Tor-Mail does not do](#what-tor-mail-does-not-do).

---

## What you can do

**Mail**
- Inbox, Sent, Drafts, Starred, Important, Spam, Archive and Trash, with bulk actions and attachments
- Drafts are encrypted in your browser to your own key before they are saved, so the server cannot read them
- Messages are encrypted and signed in your browser (OpenPGP); each message shows whether the sender's signature checked out

**Chat**
- Direct chats and groups with live updates
- Replies, reactions, editing, and delete-for-everyone
- Optional read receipts
- Disappearing messages (a timer for the chat, or per message)
- Encrypted photos and files (location and camera data are stripped from photos in your browser before upload)
- Pin, mute and archive chats (kept in your own browser)
- Groups: rename, add a second admin, and a notice for everyone when the member list changes

**Your account and keys**
- Your encryption key is created in your browser; the server never receives your private key
- Fingerprints you can compare with a contact, plus a warning if a contact's key changes
- Session list, sign out everywhere, and account deletion
- Light and dark themes; works on phone, tablet and desktop

## Getting started

1. Open your Tor-Mail address (ends in `.onion`) in **Tor Browser**.
2. Choose **Create account**. Pick a username and a long passphrase. Registration includes a short proof-of-work step, so give it a few seconds.
3. Create your encryption key when asked. **Write your key passphrase down.** Nobody can recover it for you.
4. Exchange usernames with a friend, then compare key fingerprints out of band (in person, or over a channel you already trust).

### If you lose your key passphrase
Your old messages cannot be recovered. There is no master key and no reset, by design: if the operator could
recover your messages, so could anyone who compromised the operator.

## What Tor-Mail does not do

- **It is not completely anonymous.** Tor hides network location. It does not hide what you do from someone who controls the server or your device.
- **The operator can see metadata:** who talks to whom, when, message sizes, group membership and timers. The operator cannot read message text, attachments or private keys.
- **A malicious server could serve altered JavaScript** that captures text before it is encrypted. Browser-based encryption cannot fully prevent this. Verify the address and release you use, and see [`THREAT_MODEL.md`](THREAT_MODEL.md).
- **No forward secrecy.** If someone obtains your private key and a copy of the stored ciphertext, they can read old messages.
- **Disappearing messages are best effort.** They cannot stop screenshots or copies.
- **No outside email.** There is no SMTP and no delivery to other providers.
- **No independent security audit** has been done. The project's own checks are described in [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) and [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md).

## Privacy

- No IP addresses are stored. There are no third-party scripts, analytics or fonts.
- Registration needs no email address or phone number.
- A privacy-policy template for operators is in [`docs/PRIVACY_POLICY_TEMPLATE.md`](docs/PRIVACY_POLICY_TEMPLATE.md).

---

# For operators

You run your own Tor-Mail. You need a Linux host with Docker and Docker Compose.

## Install

```bash
cp .env.example .env            # set TORMAIL_SECRET_KEY and POSTGRES_PASSWORD
docker compose up -d --build
docker compose exec tor cat /var/lib/tor/tormail/hostname     # your .onion address
./scripts/check_exposure.sh
```

Production mode refuses to start with a weak secret, a public bind address, insecure cookies, SQLite or weak Argon2id settings.
Read [`deployment/TOR.md`](deployment/TOR.md) and [`docs/INSTALL.md`](docs/INSTALL.md) first.
The Docker build, Tor and systemd units have not been run end to end in the project's development environment; verify them on your host.

## Administration

Administrators are created only on the server:

```bash
docker compose exec app python -m scripts.admin promote alice owner     # owner | security | support | operator
```

Then open `/admin`. Four roles see only the sections they need: dashboard, users, security events, health, delivery, backups,
releases, audit log and administrators. Admin accounts can suspend or delete accounts and end sessions, but the server has no way to
return anyone's messages, files or keys. Every action is written to a tamper-evident audit log. Details: [`docs/ADMIN.md`](docs/ADMIN.md).

## Backups, updates and maintenance

- Encrypted PostgreSQL backups with restore testing: [`docs/BACKUP_RESTORE.md`](docs/BACKUP_RESTORE.md)
- Signed automatic updates with health check and rollback: [`docs/UPDATES.md`](docs/UPDATES.md)
- Daily cleanup: `python -m scripts.purge`
- Load-test results and honest limits: [`docs/LOAD_TEST.md`](docs/LOAD_TEST.md), [`PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md)

## Documentation

| Topic | File |
|---|---|
| Security policy and reporting | [`SECURITY.md`](SECURITY.md) |
| What is and is not protected | [`THREAT_MODEL.md`](THREAT_MODEL.md) |
| Security audit findings | [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) |
| Deployment hardening | [`DEPLOYMENT_SECURITY.md`](DEPLOYMENT_SECURITY.md) |
| Architecture | [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| Administration | [`docs/ADMIN.md`](docs/ADMIN.md) |
| Scaling limits and plan | [`docs/SCALING.md`](docs/SCALING.md) |

# For developers

Python, FastAPI, SQLAlchemy and Alembic; PostgreSQL in production, SQLite for development; vanilla JavaScript; OpenPGP.js.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
alembic upgrade head
python -m pytest                       # TORMAIL_TEST_DATABASE_URL=postgresql+psycopg://... also tests PostgreSQL
pip install playwright && playwright install chromium && python -m pytest tests/e2e     # browser tests under the real CSP
uvicorn app.main:factory --factory --host 127.0.0.1 --port 8000
```

`requirements.lock` is hash-pinned (`pip install --require-hashes`); regenerate with
`pip-compile --generate-hashes --allow-unsafe -o requirements.lock requirements.in`, then run `pip-audit -r requirements.lock`.
