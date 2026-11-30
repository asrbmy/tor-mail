# UI redesign report (phase 1)

The brief asked for a full messenger-plus-email product. This phase delivers the parts that could be built **fully working, privacy-safe and tested**. Everything below is real (connected to the backend or to browser storage), nothing is a mock-up. What is **not** done is listed plainly at the end.

## What changed

| Area | Change |
|---|---|
| App shell | Signed-in users get a **left sidebar** with icons: Compose, Chats (unread badge), Inbox (unread badge), Starred, Archive, Sent, Trash, Keys, Settings, Operator (operators only), Privacy, theme toggle, Sign out. **Collapsible** to an icon rail on wide screens (remembered in this browser). Below 52 rem it becomes a **drawer** (menu button, scrim, Escape closes, closes when you navigate). Signed-out pages keep the simple top bar. |
| Mail | New views **Starred** and **Archive**. Each row has a checkbox, a **star**, and Archive / Mark read-unread / Move to Trash actions. A **bulk toolbar** acts on a selection (select all, mark read/unread, star/unstar, archive/move to inbox, delete, restore). "Show unread only" filter. Proper empty states per folder. Sidebar unread count. Permanent delete asks first. A visible note that mail works only between Tor-Mail accounts. |
| Chats | **Pin, mute, archive** per chat (Info panel). Pinned chats sort first with a marker; muted chats show a dimmed badge and do not count in the sidebar badge; archived chats move to an **Archived** filter. These are kept in this browser only, so the service learns nothing from them (an automated test checks the database has no such columns). |
| Settings | Split into categories (tabs, keyboard arrow navigation): General, Appearance, Privacy, Security, Encryption, Account, About. New **Theme: same as device / light / dark** and compact-sidebar option. New "What the service can see" and "Encryption" pages with the honest limits. |
| Operator page | Grouped status tiles (earlier in this session). |
| Backend | Migration `0005`: `starred` and `archived` flags on `message_recipients`. New endpoints `POST /api/mailbox/inbox/{id}/flags` and `GET /api/summary` (unread count only). `archive` and `starred` are views over the inbox rows. Trashing clears the archive flag; restore returns to the inbox. |

## Bugs the new tests caught (and fixed)

- The drawer's dimming layer sat above the drawer, so menu items could not be clicked on a phone.
- The collapsed sidebar still showed section labels (a CSS specificity mistake).

## Tests

- Python: 6 new mailbox tests (flags, views, unread counts, isolation between users, CSRF, validation). Full suite: 244 passed + 4 skipped on SQLite, 248 passed on PostgreSQL 16.
- Browser (real Chromium): new `tests/e2e/test_mailbox_ui.py` (star, archive, bulk actions, views, counts, drawer, collapse, settings tabs, theme persistence), a pin/mute/archive test, and the existing accessibility (axe, WCAG 2.1 AA) audit now also covers Starred, Archive and every settings tab in light and dark.

## Not done in this phase (and why)

- **Drafts and floating/minimisable compose window.** Server-side drafts need an encrypted-draft store (encrypted to your own key); it must not be plaintext. Not built.
- **Spam and Important folders.** There is no spam concept in a closed system yet; adding folders with no way to fill them would be decorative.
- **Contacts and a contact list.** Public-key fingerprint verification already exists (Keys page and the chat key notices); a contact book is not built.
- **Typing indicators.** Deliberately omitted: they leak live activity to the server and other users.
- **Online status.** Deliberately omitted for the same reason (and it would make "delivered" claims misleading).
- **Message search across all history.** Search runs in your browser over what is loaded and decrypted; older messages are found only after loading them. The page says so. No server-side index will be added (it would break zero-access).
- **Message bubbles redesign, reply-with-jump, emoji picker, upload progress bars, per-message forward, skeleton loaders, offline/reconnecting banner, resizable panels, sort controls, Notifications and Storage settings pages.** Existing chat features (reply, reactions, edit, delete, files, groups) remain and work; they were not visually redesigned in this phase.
- **Server-synced settings.** Theme, pins, mutes, archives and the sidebar state are per browser.

Suggested next phase, in order of value: encrypted drafts + compose window, offline/reconnecting banner and skeletons, message bubble/reply polish, contacts.
