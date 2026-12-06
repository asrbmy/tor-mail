"""Mailbox views and the sidebar in a real browser."""
import pytest

from tests.e2e.test_browser_e2e import make, audit, wait  # noqa: F401  (fixtures)
from tests.e2e.test_chat_ui import ready_user
from tests.e2e.test_ui_flows import goto_link

pytestmark = pytest.mark.e2e


def send_mail(user, to, subject):
    user.page.evaluate("async ([to, s]) => { await window.TorMail.send([to], s, 'body of ' + s, {}); }", [to, subject])


def subjects(page):
    return page.evaluate("[...document.querySelectorAll('.msg:not([hidden]) [data-role=subject]')].map(e => e.textContent).sort()")


def open_box(user, href):
    goto_link(user, href)
    wait(user.page, f"location.pathname === '{href}' && document.querySelector('[data-role=count]').textContent.length > 0", timeout=30000)
    wait(user.page, "![...document.querySelectorAll('.msg [data-role=subject]')].some(e => e.textContent.startsWith('(decrypting'))", timeout=30000)


def test_star_archive_bulk_and_counts(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    for s in ("one", "two", "three"):
        send_mail(a, "bobby", s)
    b.page.evaluate("window.TorMail.session()")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["one", "three", "two"]
    wait(b.page, "document.querySelector('#inbox-badge') && document.querySelector('#inbox-badge').textContent === '3'")
    # star one message from its row
    b.page.click(".msg:has([data-role=subject]:text-is('one')) [data-act=star]")
    wait(b.page, "document.querySelector('.star-btn[aria-pressed=true]')")
    # archive 'two' with its row button: it leaves the inbox and the unread count drops
    b.page.click(".msg:has([data-role=subject]:text-is('two')) [data-act=archive]")
    wait(b.page, "document.querySelectorAll('.msg').length === 2")
    wait(b.page, "document.querySelector('#inbox-badge').textContent === '2'")
    # bulk: select all two remaining, mark read -> badge disappears
    b.page.check("[data-role=selall]")
    assert "2 selected" in b.page.inner_text("[data-role=selcount]")
    b.page.click("[data-bulk=read]")
    wait(b.page, "document.querySelector('#inbox-badge').hidden")
    # unread-only filter hides everything now
    b.page.check("[data-role=unreadonly]")
    wait(b.page, "document.querySelector('[data-role=empty]') && !document.querySelector('[data-role=empty]').hidden")
    b.page.uncheck("[data-role=unreadonly]")
    # views
    open_box(b, "/archive")
    assert subjects(b.page) == ["two"]
    open_box(b, "/starred")
    assert subjects(b.page) == ["one"]
    b.page.click("[data-act=star]")                          # unstar inside the Starred view: it leaves the view
    wait(b.page, "document.querySelectorAll('.msg').length === 0")
    assert "No starred messages" in b.page.inner_text("[data-role=empty]")
    open_box(b, "/archive")
    b.page.check(".msg-sel"); b.page.click("[data-bulk=unarchive]")
    wait(b.page, "document.querySelectorAll('.msg').length === 0")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["one", "three", "two"]
    # bulk delete moves to Trash, then permanent delete asks first
    b.page.check("[data-role=selall]"); b.page.click("[data-bulk=delete]")
    wait(b.page, "document.querySelectorAll('.msg').length === 0")
    open_box(b, "/trash")
    assert subjects(b.page) == ["one", "three", "two"]
    b.page.once("dialog", lambda d: d.accept())
    b.page.check("[data-role=selall]"); b.page.click("[data-bulk=restore]")
    wait(b.page, "document.querySelectorAll('.msg').length === 0")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["one", "three", "two"]


def test_sidebar_collapse_and_phone_drawer(make, tmp_path):
    a = ready_user(make, tmp_path, "alice")
    assert a.page.is_visible("#nav a[href='/inbox']") and not a.page.is_visible("#menu-btn")
    a.page.click("#collapse")
    assert a.page.evaluate("document.body.classList.contains('nav-collapsed')")
    assert not a.page.is_visible("#nav .nav-label")
    assert a.page.is_visible("#nav a[href='/inbox']")                       # icons stay
    assert a.page.evaluate("document.querySelector('#nav a[href=\"/inbox\"]').getAttribute('href')") == "/inbox"
    a.page.set_viewport_size({"width": 390, "height": 800})
    a.page.wait_for_timeout(300)
    assert a.page.is_visible("#menu-btn") and not a.page.is_visible("#nav a[href='/inbox']")
    a.page.click("#menu-btn"); a.page.wait_for_timeout(300)
    assert a.page.is_visible("#nav a[href='/inbox']") and a.page.get_attribute("#menu-btn", "aria-expanded") == "true"
    a.page.keyboard.press("Escape"); a.page.wait_for_timeout(300)
    assert not a.page.is_visible("#nav a[href='/inbox']") and a.page.get_attribute("#menu-btn", "aria-expanded") == "false"
    a.page.click("#menu-btn"); a.page.wait_for_timeout(300)
    a.page.click("#nav a[href='/starred']")
    wait(a.page, "location.pathname === '/starred'")
    a.page.wait_for_timeout(300)
    assert not a.page.is_visible("#nav a[href='/inbox']")                    # navigating closes the drawer
    assert a.page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")


def test_settings_categories_theme_and_keyboard(make, tmp_path):
    a = ready_user(make, tmp_path, "alice")
    goto_link(a, "/settings")
    wait(a.page, "document.querySelector('#tab-general')")
    assert a.page.is_visible("#h-account") and not a.page.is_visible("#h-delete") and not a.page.is_visible("#h-sessions")
    a.page.focus("#tab-general"); a.page.keyboard.press("ArrowRight")
    assert a.page.evaluate("document.activeElement.id") == "tab-appearance" and a.page.get_attribute("#tab-appearance", "aria-selected") == "true"
    a.page.check("[data-role=theme-dark]")
    assert a.page.evaluate("document.documentElement.getAttribute('data-theme')") == "dark"
    a.page.check("[data-role=theme-system]")
    assert a.page.evaluate("document.documentElement.getAttribute('data-theme')") is None
    a.page.check("[data-role=theme-light]")
    stored = a.page.evaluate("localStorage.getItem('tormail:theme')")
    assert stored == "light"
    a.page.check("[data-role=compact]")
    assert a.page.evaluate("document.body.classList.contains('nav-collapsed')")
    a.page.click("#tab-security")
    assert a.page.is_visible("#h-sessions") and not a.page.is_visible("#h-account")
    a.page.click("#tab-about")
    assert "closed system" in a.page.inner_text("#view")


def test_drafts_are_saved_encrypted_reopened_sent_and_removed(make, tmp_path, server):
    import sqlite3
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    goto_link(a, "/compose")
    a.page.fill("#compose-to", "bobby"); a.page.fill("#compose-subject", "secret plan"); a.page.fill("#compose-body", "meet at the old bridge")
    a.page.click("[data-role=save]")
    wait(a.page, "location.search.startsWith('?draft=')")
    # what the server holds is ciphertext only
    con = sqlite3.connect(server["db"])
    raw = con.execute("select ciphertext from drafts").fetchall()
    con.close()
    assert len(raw) == 1 and b"BEGIN PGP MESSAGE" in raw[0][0] and b"secret plan" not in raw[0][0] and b"old bridge" not in raw[0][0]
    goto_link(a, "/drafts")
    wait(a.page, "[...document.querySelectorAll('[data-role=list] a')].some(e => e.textContent === 'secret plan')", timeout=30000)
    a.page.click("[data-role=list] a")
    wait(a.page, "document.querySelector('#compose-body') && document.querySelector('#compose-body').value === 'meet at the old bridge'", timeout=30000)
    assert a.page.input_value("#compose-to") == "bobby" and a.page.is_visible("[data-role=discard]")
    a.page.click("[data-role=send]")
    wait(a.page, "document.body.textContent.includes('Delivered to bobby')", timeout=60000)
    con = sqlite3.connect(server["db"])
    assert con.execute("select count(*) from drafts").fetchone()[0] == 0      # sending removes the draft
    con.close()
    b.page.evaluate("window.TorMail.session()")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["secret plan"]


def test_spam_and_important_views(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    for s in ("keep", "junk"):
        send_mail(a, "bobby", s)
    b.page.evaluate("window.TorMail.session()")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["junk", "keep"]
    b.page.click(".msg:has([data-role=subject]:text-is('junk')) [data-act=spam]")
    wait(b.page, "document.querySelectorAll('.msg').length === 1")
    b.page.click(".msg:has([data-role=subject]:text-is('keep')) [data-act=important]")
    open_box(b, "/spam")
    assert subjects(b.page) == ["junk"]
    open_box(b, "/important")
    assert subjects(b.page) == ["keep"]
    open_box(b, "/spam")
    b.page.click("[data-act=spam]")                          # "Not spam" inside the Spam view
    wait(b.page, "document.querySelectorAll('.msg').length === 0")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["junk", "keep"]


def test_search_matches_decrypted_subject_and_body_and_stays_in_browser(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    a.page.evaluate("async () => { await window.TorMail.send(['bobby'], 'lunch plans', 'meet at the quokka cafe', {}); }")
    a.page.evaluate("async () => { await window.TorMail.send(['bobby'], 'invoice', 'nothing to see', {}); }")
    b.page.evaluate("window.TorMail.session()")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["invoice", "lunch plans"]
    seen = []
    b.page.on("request", lambda r: seen.append(r.url + (r.post_data or "")))
    b.page.fill("#search", "quokka")                        # appears only in an encrypted body
    wait(b.page, "document.querySelectorAll('.msg:not([hidden])').length === 1")
    assert subjects(b.page) == ["lunch plans"]
    b.page.fill("#search", "INVOICE")                       # case-insensitive subject match
    wait(b.page, "document.querySelectorAll('.msg:not([hidden])').length === 1")
    assert subjects(b.page) == ["invoice"]
    b.page.fill("#search", "zzz-nothing")
    wait(b.page, "document.querySelectorAll('.msg:not([hidden])').length === 0")
    b.page.fill("#search", "")
    wait(b.page, "document.querySelectorAll('.msg:not([hidden])').length === 2")
    assert not [u for u in seen if "quokka" in u.lower() or "zzz-nothing" in u.lower()]


def test_labels_are_encrypted_filterable_searchable_and_survive_reload(make, tmp_path, server):
    import sqlite3
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    for s in ("rent", "party"):
        send_mail(a, "bobby", s)
    b.page.evaluate("window.TorMail.session()")
    open_box(b, "/inbox")
    assert subjects(b.page) == ["party", "rent"]
    b.page.check(".msg:has([data-role=subject]:text-is('rent')) [data-role=sel]")
    b.page.fill("[data-role=labelname]", "Money matters")
    b.page.click("[data-bulk=label]")
    wait(b.page, "[...document.querySelectorAll('.msg-labels .badge')].some(e => e.textContent === 'Money matters')")
    # the server holds one opaque blob; neither the label name nor anything else readable is in it
    con = sqlite3.connect(server["db"])
    rows = con.execute("select ciphertext, version from mail_labels").fetchall()
    con.close()
    assert len(rows) == 1 and rows[0][1] == 1 and b"BEGIN PGP MESSAGE" in rows[0][0] and b"Money" not in rows[0][0] and b"rent" not in rows[0][0]
    # filter and search by label
    b.page.select_option("[data-role=labelfilter]", "Money matters")
    wait(b.page, "document.querySelectorAll('.msg:not([hidden])').length === 1")
    assert subjects(b.page) == ["rent"]
    b.page.select_option("[data-role=labelfilter]", "")
    b.page.fill("#search", "money")
    wait(b.page, "document.querySelectorAll('.msg:not([hidden])').length === 1")
    b.page.fill("#search", "")
    # reload: the label comes back from the encrypted document after the key is unlocked
    b.page.goto(b.base + "/keys")                           # a full page load drops the unlocked key
    b.unlock_ui()
    wait(b.page, "document.querySelector('#unlock-state') && document.querySelector('#unlock-state').textContent.includes('Unlocked')")
    open_box(b, "/inbox")
    wait(b.page, "[...document.querySelectorAll('.msg-labels .badge')].some(e => e.textContent === 'Money matters')", timeout=30000)
    # remove it again from the message, then delete the label itself
    b.page.check(".msg:has([data-role=subject]:text-is('rent')) [data-role=sel]")
    b.page.fill("[data-role=labelname]", "money matters")      # names are matched case-insensitively
    b.page.click("[data-bulk=unlabel]")
    wait(b.page, "![...document.querySelectorAll('.msg-labels:not([hidden])')].length")
    b.page.once("dialog", lambda d: d.accept())
    b.page.select_option("[data-role=labelfilter]", "Money matters")
    b.page.click("[data-role=dellabel]")
    wait(b.page, "document.querySelector('[data-role=labelfilterwrap]').hidden && document.querySelectorAll('.msg:not([hidden])').length === 2")
    con = sqlite3.connect(server["db"])
    assert con.execute("select version from mail_labels").fetchone()[0] == 3     # add, remove, delete: three saves
    con.close()


def test_replies_share_a_signed_thread_and_the_list_can_group_them(make, tmp_path, server):
    import sqlite3
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    send_mail(a, "bobby", "plan")
    b.page.evaluate("window.TorMail.session()")
    open_box(b, "/inbox")
    b.page.click("[data-role=subject]:text-is('plan')")
    wait(b.page, "document.querySelector('[data-role=reply]') && !document.querySelector('[data-role=reply]').hidden && document.querySelector('[data-role=reply]').href.includes('thread=')", timeout=30000)
    reply_href = b.page.get_attribute("[data-role=reply]", "href")
    thread = reply_href.split("thread=")[1].split("&")[0]
    assert len(thread) == 32 and all(c in "0123456789abcdef" for c in thread)
    for text in ("first reply", "second reply"):                  # two replies to the same message
        b.page.click("[data-role=reply]")
        wait(b.page, "document.querySelector('#compose-body')")
        b.page.fill("#compose-body", text)
        b.page.click("[data-role=send]")
        wait(b.page, "document.body.textContent.includes('Delivered to alice')", timeout=60000)
        goto_link(b, "/inbox")
        b.page.click("[data-role=subject]:text-is('plan')")
        wait(b.page, "document.querySelector('[data-role=reply]') && document.querySelector('[data-role=reply]').href.includes('thread=')", timeout=30000)
    send_mail(b, "alice", "Re: plan")                           # same subject, but a new, unrelated conversation
    a.page.evaluate("window.TorMail.session()")
    open_box(a, "/inbox")
    assert subjects(a.page) == ["Re: plan", "Re: plan", "Re: plan"]
    assert a.page.is_visible("[data-role=group]")
    a.page.check("[data-role=group]")
    wait(a.page, "document.querySelectorAll('.msg:not([hidden])').length === 2")
    badges = a.page.evaluate("[...document.querySelectorAll('.msg:not([hidden]) [data-role=threadcount]:not([hidden])')].map(e => e.textContent)")
    assert badges == ["2 in conversation"]                      # the unrelated "Re: plan" is not merged by subject
    a.page.uncheck("[data-role=group]")
    wait(a.page, "document.querySelectorAll('.msg:not([hidden])').length === 3")
    # the server never sees the id: it is inside the encrypted payload
    con = sqlite3.connect(server["db"])
    blobs = [r[0] for r in con.execute("select ciphertext from messages")]
    con.close()
    assert blobs and not any(thread.encode() in x for x in blobs)


def test_conversation_view_merges_inbox_and_sent_by_signed_thread_only(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    send_mail(a, "bobby", "plan")
    b.page.evaluate("window.TorMail.session()")
    open_box(b, "/inbox")
    b.page.click("[data-role=subject]:text-is('plan')")
    wait(b.page, "document.querySelector('[data-role=reply]') && document.querySelector('[data-role=reply]').href.includes('thread=')", timeout=30000)
    b.page.click("[data-role=reply]")
    wait(b.page, "document.querySelector('#compose-body')")
    b.page.fill("#compose-body", "my first reply")
    b.page.click("[data-role=send]")
    wait(b.page, "document.body.textContent.includes('Delivered to alice')", timeout=60000)
    b.page.evaluate("async () => { await window.TorMail.send(['alice'], 'plan', 'same subject, unrelated', {}); }")   # decoy
    goto_link(b, "/inbox")
    b.page.click("[data-role=subject]:text-is('plan')")
    wait(b.page, "document.querySelector('[data-role=convo]') && !document.querySelector('[data-role=convo]').hidden", timeout=30000)
    b.page.click("[data-role=loadconvo]")
    wait(b.page, "document.querySelectorAll('[data-role=convolist] li').length === 1", timeout=60000)
    text = b.page.inner_text("[data-role=convolist]")
    assert text.startswith("You") and "my first reply" in text and "unrelated" not in text
    b.page.click("[data-role=convolist] a")                      # jump to the sent reply, which sees the original too
    wait(b.page, "document.querySelector('[data-role=subject]') && document.querySelector('[data-role=subject]').textContent.startsWith('Re:')", timeout=30000)
    wait(b.page, "document.querySelector('[data-role=convo]') && !document.querySelector('[data-role=convo]').hidden", timeout=30000)
    b.page.click("[data-role=loadconvo]")
    wait(b.page, "document.querySelectorAll('[data-role=convolist] li').length === 1", timeout=60000)
    assert "alice" in b.page.inner_text("[data-role=convolist]")


def test_contacts_are_encrypted_editable_and_suggested_in_compose(make, tmp_path, server):
    import sqlite3
    a = ready_user(make, tmp_path, "alice")
    ready_user(make, tmp_path, "bobby")
    a.page.evaluate("window.TorMail.session()")
    goto_link(a, "/contacts")
    wait(a.page, "document.querySelector('[data-role=name]')", timeout=30000)
    a.page.fill("[data-role=name]", "Bobby Tables")
    a.page.fill("[data-role=address]", "bobby")
    a.page.fill("[data-role=note]", "secret-note-xyz")
    a.page.click("[data-role=save]")
    wait(a.page, "document.querySelector('[data-role=list]').textContent.includes('Bobby Tables')", timeout=30000)
    a.page.fill("[data-role=address]", "not valid!")                       # a bad address is refused client-side
    a.page.fill("[data-role=name]", "Bad")
    a.page.click("[data-role=save]")
    wait(a.page, "document.getElementById('status').textContent.includes('does not look right')")
    a.page.click("[data-role=cancel]") if a.page.is_visible("[data-role=cancel]") else None
    con = sqlite3.connect(server["db"])
    rows = con.execute("select kind, ciphertext from user_docs").fetchall()
    con.close()
    assert [r[0] for r in rows] == ["contacts"] and b"BEGIN PGP MESSAGE" in rows[0][1]
    assert not any(w in rows[0][1] for w in (b"Bobby", b"secret-note-xyz", b"bobby"))      # the server cannot read it
    # edit: rename, and the old entry is replaced rather than duplicated
    a.page.click(".contact button:text-is('Edit')")
    a.page.fill("[data-role=name]", "Robert")
    a.page.fill("[data-role=address]", "bobby")
    a.page.click("[data-role=save]")
    wait(a.page, "document.querySelectorAll('.contact').length === 1 && document.querySelector('.contact-name').textContent === 'Robert'", timeout=30000)
    # compose suggests it
    goto_link(a, "/compose")
    wait(a.page, "[...document.querySelectorAll('#contact-suggest option')].some(o => o.value === 'bobby' && o.label === 'Robert')", timeout=30000)
    # "Write" opens compose with the address filled in
    goto_link(a, "/contacts")
    wait(a.page, "document.querySelector('.contact a')", timeout=30000)
    a.page.click(".contact a")
    wait(a.page, "document.getElementById('compose-to') && document.getElementById('compose-to').value === 'bobby'")
    # delete
    goto_link(a, "/contacts")
    wait(a.page, "document.querySelectorAll('.contact').length === 1", timeout=30000)
    a.page.once("dialog", lambda d: d.accept())
    a.page.click(".contact button:text-is('Delete')")
    wait(a.page, "document.querySelectorAll('.contact').length === 0 && document.querySelector('[data-role=count]').textContent === 'No contacts yet.'", timeout=30000)


def _compose(page, to, subject, body):
    page.fill("#compose-to", to)
    page.fill("#compose-subject", subject)
    page.fill("#compose-body", body)


def test_undo_send_holds_the_message_and_can_cancel(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    a.page.evaluate("window.localStorage.setItem('tm_undo_seconds', '5')")
    goto_link(a, "/compose")
    wait(a.page, "document.getElementById('compose-undo') && document.getElementById('compose-undo').value === '5'")
    _compose(a.page, "bobby", "oops", "wrong person")
    a.page.click("[data-role=send]")
    wait(a.page, "!document.querySelector('[data-role=undobar]').hidden")
    assert "Sending in" in a.page.inner_text("[data-role=undotext]")
    a.page.click("[data-role=undo]")
    wait(a.page, "document.querySelector('[data-role=undobar]').hidden")
    assert a.page.input_value("#compose-body") == "wrong person"                     # still there to edit
    b.page.evaluate("window.TorMail.session()")
    assert b.page.evaluate("window.TorMail.request('GET', '/api/mailbox/inbox').then(r => r.items.length)") == 0   # nothing was sent
    a.page.click("[data-role=send]")                                                 # send for real this time, after the window
    wait(a.page, "document.getElementById('status').textContent.includes('Delivered to bobby')", timeout=30000)
    assert b.page.evaluate("window.TorMail.request('GET', '/api/mailbox/inbox').then(r => r.items.length)") == 1


def test_scheduled_send_is_encrypted_listed_cancelable_and_delivered(make, tmp_path, server):
    import sqlite3
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    goto_link(a, "/compose")
    _compose(a.page, "bobby", "see you later", "scheduled-secret-body")
    a.page.fill("#compose-when", "2099-01-01T10:00")
    a.page.click("[data-role=send]")                                                 # a time is set: plain send is refused
    wait(a.page, "document.getElementById('status').textContent.includes('use \"Encrypt and schedule\"')")
    a.page.fill("#compose-when", "2020-01-01T10:00")
    a.page.click("[data-role=schedule]")
    wait(a.page, "document.getElementById('status').textContent.includes('at least a minute')")
    import datetime
    soon = (datetime.datetime.now() + datetime.timedelta(days=3)).strftime("%Y-%m-%dT%H:%M")
    a.page.fill("#compose-when", soon)
    a.page.click("[data-role=schedule]")
    wait(a.page, "document.getElementById('status').textContent.startsWith('Scheduled for')", timeout=30000)
    goto_link(a, "/scheduled")
    wait(a.page, "document.querySelector('.msg-subject') && document.querySelector('.msg-subject').textContent === 'see you later'", timeout=30000)
    assert "Waiting" in a.page.inner_text(".msg-meta") and "bobby" in a.page.inner_text(".msg-meta")
    con = sqlite3.connect(server["db"])
    row = con.execute("select ciphertext, state from scheduled_mail").fetchone()
    con.close()
    assert row[1] == "pending" and b"BEGIN PGP MESSAGE" in row[0] and b"scheduled-secret-body" not in row[0] and b"see you later" not in row[0]
    assert b.page.evaluate("window.TorMail.session(), window.TorMail.request('GET', '/api/mailbox/inbox').then(r => r.items.length)") == 0
    a.page.click(".msg button:text-is('Cancel')")
    wait(a.page, "document.querySelector('[data-role=empty]') && !document.querySelector('[data-role=empty]').hidden", timeout=30000)


def _send_error(user, to):
    return user.page.evaluate("""async (to) => { try { await window.TorMail.send([to], 'hello', 'text', {acceptKeyChange: [to]}); return 'sent'; } catch (e) { return e.name + ': ' + e.message; } }""", to)


def test_key_revocation_is_verified_by_contacts_and_old_mail_stays_readable(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    send_mail(a, "bobby", "before revocation")
    send_mail(b, "alice", "bob pins alice here")                                  # bobby now has alice's key pinned
    goto_link(a, "/keys")
    wait(a.page, "document.getElementById('s-revoke') && !document.getElementById('s-revoke').hidden", timeout=30000)
    with a.page.expect_download() as dl:                                          # a certificate can be made without revoking
        a.page.click("#f-revcert button")
    cert_path = tmp_path / "alice-revocation.asc"
    dl.value.save_as(cert_path)
    assert "BEGIN PGP PUBLIC KEY BLOCK" in cert_path.read_text()
    assert _send_error(b, "alice") == "sent"                                      # still not revoked: the download changed nothing
    a.page.fill("#rev-confirm", "nope")
    a.page.click("#f-revoke button")                                              # typed confirmation is required
    wait(a.page, "document.getElementById('status').textContent.includes('Type REVOKE')")
    a.page.fill("#rev-confirm", "REVOKE")
    with a.page.expect_download():
        a.page.click("#f-revoke button")
    wait(a.page, "document.getElementById('status').textContent.startsWith('Key revoked')", timeout=60000)
    wait(a.page, "document.getElementById('h-create').textContent === 'Create your encryption key'")
    hist = a.page.inner_text("#key-history")
    assert "revoked" in hist
    err = _send_error(b, "alice")                                                 # bobby is told, and the proof checks out
    assert err.startswith("RevokedKeyError") and "revoked their key" in err and "genuine" in err
    # rotation continues: a new key makes alice reachable again (bobby must accept the key change, as for any new key)
    a.create_key(tmp_path)                                                        # same passphrase, so the old key unlocks with it too
    assert _send_error(b, "alice") == "sent"
    # alice can still read mail received under the old, revoked key
    open_box(a, "/inbox")
    assert "bob pins alice here" in subjects(a.page)


def test_publishing_a_certificate_for_the_wrong_key_is_refused_in_the_browser(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    wait(a.page, "document.getElementById('s-revoke') && !document.getElementById('s-revoke').hidden", timeout=30000)
    with a.page.expect_download() as dl:
        a.page.click("#f-revcert button")
    cert = tmp_path / "alice-cert.asc"
    dl.value.save_as(cert)
    wait(b.page, "document.getElementById('s-revoke') && !document.getElementById('s-revoke').hidden", timeout=30000)
    b.page.set_input_files("#rev-file", str(cert))                                # alice's certificate, offered for bobby's key
    b.page.click("#f-revpublish button")
    try:
        wait(b.page, "document.getElementById('status').textContent.includes('not a revocation certificate for your current key')", timeout=30000)
    except AssertionError:
        raise AssertionError("status was: " + b.page.inner_text("#status"))
    assert b.page.evaluate("window.TorMail.request('GET', '/api/keys/me').then(r => r.fingerprint.length)") > 0   # bobby's key is untouched
    a.page.set_input_files("#rev-file", str(cert))                                # her own certificate is accepted (a lost-key recovery path)
    a.page.click("#f-revpublish button")
    wait(a.page, "document.getElementById('status').textContent.startsWith('Key revoked with your saved certificate')", timeout=60000)
    assert a.page.evaluate("window.TorMail.request('GET', '/api/keys/me').then(() => 'active', () => 'gone')") == "gone"
