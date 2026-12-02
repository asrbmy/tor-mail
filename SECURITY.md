# Security Policy

Tor-Mail is a privacy tool built by a small team. It has had **no independent audit**. Do not rely on it to protect
people who face serious harm until it has had one. What was checked, and what was not, is in
[`SECURITY_AUDIT.md`](SECURITY_AUDIT.md). The design, attackers and limits are in [`THREAT_MODEL.md`](THREAT_MODEL.md).
Running it safely is in [`DEPLOYMENT_SECURITY.md`](DEPLOYMENT_SECURITY.md).

## Reporting a vulnerability
- **Do not open a public issue** for a security problem.
- Use GitHub's private vulnerability reporting on the repository (Security tab, "Report a vulnerability"). If that is
  not enabled, contact the repository owner privately and ask for a private channel before sending details.
- Please include: what you found, the steps to reproduce it, which version or commit, and what you think the impact is.
  Do not include real user data. Test only against your own installation.
- What to expect: an acknowledgement within 7 days, a fix or a clear plan within 90 days, and credit in the release
  notes if you want it. If a flaw is being actively abused we will ship a fix sooner and say so.

## Administrator roles
Administrators are created only on the server (`python -m scripts.admin promote NAME ROLE`); the web interface cannot create or
raise one. Four roles (owner, security, support, operator) get least-privilege permissions checked on the server for every request,
and every denied attempt is written to a tamper-evident audit log. No role has an endpoint for messages, files, keys or contact
lists, and a test walks every admin route to keep it that way. The dashboard cannot run backups, restores or updates. Anyone with
shell access to the server can of course do more than a role allows; that is a server-trust question covered in `THREAT_MODEL.md`
section 9. Details, the permission matrix, the retention rule and the audit design: `docs/ADMIN.md`.

## Backups
Backups are encrypted with `age` before they reach disk; the decryption key must be kept off the server. See `docs/BACKUP_RESTORE.md`.

## Scope
In scope: the application code, the Docker and Tor configuration, the updater, and the documentation claims.
Out of scope: attacks on the Tor network itself, on a user's device or browser, social engineering, and denial of
service by flooding the Tor network.

## Supported versions
Only the newest signed release (`vX.Y.Z` tag) receives fixes. Run the updater (`docs/UPDATES.md`).

## Ground rules for contributors
- Never commit secrets, `.env` files, or Tor onion identity keys (`hs_ed25519_secret_key`).
- No custom cryptography. Use OpenPGP.js and the standard library of the platform.
- Private keys never reach the server in a form it can read. A change that breaks this is a security bug.
- Every security fix needs a regression test that fails without the fix.

## What we do not claim
Tor-Mail does not make anyone completely anonymous and is not unhackable. A server operator who controls the
JavaScript delivered to browsers can defeat browser-side encryption. See `THREAT_MODEL.md` section 9.


## Drafts
A draft is an OpenPGP message the browser encrypts and signs to the author's own key; the server stores it as an opaque blob tied to the owner, with its size and last-saved time, and returns it only to that owner (another account gets the same 404 as for a missing draft). Recipients, subject and text are inside the ciphertext. Limits: 50 drafts per account (configurable), the same maximum size as a message, plaintext is refused by the same armour check as sent mail (a structural check, not proof of encryption). Drafts are deleted when sent, discarded, or when the account is deleted. Drafts are not searchable on the server.
