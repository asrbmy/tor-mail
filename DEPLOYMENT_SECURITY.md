# Deployment security

Read this before putting a Tor-Mail instance in front of real people. Commands for installing are in
`docs/INSTALL.md`; updating is in `docs/UPDATES.md`. Items marked **(untested)** could not be run in the development
environment and need a check on your own host.

## 1. Requirements
1. **A dedicated host** you control, with full-disk encryption, automatic security updates, and no other services.
2. **No public ports.** Compose publishes none. After starting, run `scripts/check_exposure.sh` on the host and look at
   `ss -tlnp` yourself. The app must only be reachable through the onion address. **(untested on a real host)**
3. **Secrets in `.env` only**, file mode `0600`, never in git: `POSTGRES_PASSWORD` (hex), `TORMAIL_SECRET_KEY`
   (32+ random characters, e.g. `openssl rand -hex 32`). The app refuses to start in production without a proper secret,
   with SQLite, with weak Argon2 settings, or with insecure cookies.
4. **Pin the base images by digest** (`python`, `postgres`, `alpine`) in `Dockerfile`, `tor/Dockerfile` and
   `docker-compose.yml` once you have chosen versions, and rebuild on security releases.
5. **Do not change the network design:** database and app on the `internal` network, the Tor container on the only
   network with internet access, the Tor-to-app hop over a Unix socket. Never add `ports:` to any service.
6. **Logs:** access logging is off. Do not add a reverse proxy that logs requests. Keep container logs short-lived
   (they are limited to 3 x 10 MB by default).
7. **Operator contact** (`TORMAIL_OPERATOR_CONTACT`) shown on the privacy page, so users know who runs the service.
8. **Server key backup stays off** (`TORMAIL_ALLOW_SERVER_KEY_BACKUP` unset or `false`) unless you accept that a database
   thief could guess users' key passphrases offline.

## 2. Known deployment limits (not fixed, by design or by cost)
- The application connects to PostgreSQL as the database owner, because it runs migrations at start-up. A bug that
  gives an attacker SQL execution therefore has full database rights. Splitting a migration role from a runtime role
  is a planned improvement.
- Containers are not scanned for known vulnerabilities by this repository. Run `trivy image` (or similar) yourself.
- Tor protections against onion-service flooding are enabled in `tor/torrc`; their effect has not been measured.

## 3. Key management
- **Users' keys** are made in the browser and protected by a passphrase. The server never sees the private key unless
  the operator enabled server backups and the user opted in (see above). A lost key and passphrase cannot be recovered
  by anyone.
- **Onion identity key** (`hs_ed25519_secret_key`, in the `torkeys` volume): whoever has it can impersonate your
  service, and users will not get a warning. Back it up encrypted, restrict access, and if it leaks, move to a new
  address and tell users through another channel.
- **Release signing key** (for the updater): create it on your own computer, never on the server, and keep a backup
  offline. Only its **public** part goes on the server. If it leaks, anyone can ship code that reads every message:
  revoke it, rotate the key on every server, and treat the incident as a full compromise.
- **Secrets rotation:** changing `TORMAIL_SECRET_KEY` logs everyone out and invalidates open registration challenges;
  it does not touch message data.

## 4. Backups
- Back up the database with `pg_dump` and **encrypt** the file (the updater uses `age`) before it leaves the host.
  A backup contains all ciphertext, usernames, memberships and timestamps: treat it as sensitive.
- Keep few and short-lived backups. Deleted accounts and expired messages live on in old backups, so the privacy
  policy must say how long you keep them. The updater deletes its own pre-update backups beyond `BACKUP_KEEP`.
- Back up the `torkeys` volume separately and more carefully than the database.
- **Test a restore** before you need it. **(untested here)**

## 5. Update verification
- Only `vX.Y.Z` tags signed with your release key are installed, only as a fast-forward of what is installed, never over
  local changes. See `docs/UPDATES.md`. Run `scripts/update.sh --check` and read the change list before applying.
- After an update, compare what the server delivers with the release:
  `curl --socks5-hostname 127.0.0.1:9050 http://<onion>/.well-known/assets.json` lists the SHA-256 of every script and
  style file. Users and independent reviewers can do the same.
- A rollback does not undo database migrations; restore from the pre-update backup if a migration went wrong.

## 6. Incident response
1. **Suspected server compromise or leaked signing key:** take the service offline (`docker compose stop`), keep a
   forensic copy of the disk if you can, and assume the JavaScript users received may have been altered. Tell users to
   treat messages from that period as exposed.
2. **Rebuild** on a clean host from a verified, signed release. Restore data only from a backup you trust.
3. **Rotate:** `TORMAIL_SECRET_KEY`, `POSTGRES_PASSWORD`, the release signing key if involved, and the onion key if it
   may have leaked (new address).
4. **Tell users** plainly what happened and what it may have exposed. Do not downplay it.
5. **Report** a flaw in Tor-Mail itself privately to the maintainers (`SECURITY.md`).
6. Write down what happened and add a regression test for the cause.

## 7. Recovery procedures
- **User forgot the account password:** there is no reset (the service holds no email). The account is gone; the user
  registers again. Their old messages stay unreadable only if they also lost their key.
- **User lost the key or passphrase:** nobody can recover it. They create a new key; contacts get a key-change warning.
- **Host lost:** new host, install from a signed release, restore the encrypted database backup and the `torkeys`
  volume. With the same onion key the address is unchanged.
- **Failed update:** the updater rolls the code back automatically if the app does not become healthy. If the database
  was migrated, restore the pre-update backup.
