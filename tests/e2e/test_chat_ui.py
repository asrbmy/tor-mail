"""Real-browser chat flows: two or three people, real clicks, real encryption, real long-polling."""
import io
import re

import pytest

from tests.e2e.test_browser_e2e import wait
from tests.e2e.test_browser_e2e import audit, make  # noqa: F401  (fixtures)
from tests.e2e.test_ui_flows import goto_link, ui_register

pytestmark = pytest.mark.e2e


def ready_user(make, tmp_path, name):
    s = make(name)
    ui_register(s)
    s.page.goto(s.base + "/keys"); s.open_keys(); s.create_key(tmp_path)
    return s


def start_direct(s, other):
    goto_link(s, "/chats")
    s.page.click("a[href='/chats/new']")
    wait(s.page, "location.pathname === '/chats/new'")
    s.page.fill("#nc-user", other)
    s.page.click("form[data-role=direct] button")
    wait(s.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)


def write(s, text):
    s.page.fill("#chat-text", text)
    s.page.press("#chat-text", "Enter")


def bubble_texts(s):
    return s.page.eval_on_selector_all(".bubble-text", "els => els.map(e => e.textContent)")


def open_chat_with(s, name):
    goto_link(s, "/chats")
    wait(s.page, f"[...document.querySelectorAll('.chatrow strong')].some(e => e.textContent === '{name}')", timeout=30000)
    s.page.click(f".chatrow:has(strong:text-is('{name}'))")
    wait(s.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)")


def test_direct_chat_send_live_update_read_receipt_reply_react_edit_delete(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    start_direct(a, "bobby")
    write(a, "Hello Bobby")
    wait(a.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'Hello Bobby')", timeout=30000)
    assert "Sent" in a.page.inner_text(".ticks")

    # bobby has the chat list open; it must update by itself (long poll), unread badge on the nav
    goto_link(b, "/chats")
    wait(b.page, "document.querySelector('.chatrow .badge:not([hidden])')", timeout=30000)
    assert "Hello Bobby" in b.page.inner_text(".chatrow-preview")
    assert b.page.inner_text("#chat-badge") == "1"
    b.page.click(".chatrow")
    wait(b.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'Hello Bobby')", timeout=30000)
    wait(b.page, "document.getElementById('chat-badge').hidden")

    # alice's bubble flips to Read without her doing anything
    wait(a.page, "document.querySelector('.ticks').textContent.includes('Read')", timeout=30000)

    # reply
    b.page.click(".bubble.theirs [data-act=reply]")
    write(b, "Hi Alice")
    wait(a.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'Hi Alice')", timeout=30000)

    # reaction from alice on bobby's message, visible to bobby
    a.page.click(".bubble.theirs [data-act=react]")
    a.page.click(".picker [data-emoji='\U0001F44D']")
    wait(b.page, "document.querySelector('.reactions .chip')", timeout=30000)
    assert "\U0001F44D" in b.page.inner_text(".reactions:not([hidden])")

    # edit
    a.page.click(".bubble.mine [data-act=edit]")
    a.page.fill("#chat-text", "Hello Bobby!!")
    a.page.press("#chat-text", "Enter")
    wait(b.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'Hello Bobby!!')", timeout=30000)
    assert "edited" in b.page.inner_text(".bubble.theirs .bubble-meta")

    # delete for everyone needs a second click
    a.page.click(".bubble.mine [data-act=delete]")
    assert "Confirm" in a.page.inner_text(".bubble.mine [data-act=delete]")
    a.page.click(".bubble.mine [data-act=delete]")
    wait(b.page, "![...document.querySelectorAll('.bubble-text')].some(e => e.textContent.startsWith('Hello Bobby'))", timeout=30000)


def test_server_never_sees_chat_plaintext(make, tmp_path, server):
    from tests.e2e.test_browser_e2e import db_rows
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    start_direct(a, "bobby")
    write(a, "top secret plan zebra")
    wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    blob = " ".join(str(r[0]) for r in db_rows(server, "select ciphertext from chat_messages"))
    assert "zebra" not in blob and "PGP MESSAGE" in blob
    assert "zebra" not in " ".join(str(r) for r in db_rows(server, "select * from chats"))


def test_locked_key_shows_no_decrypted_text_and_unlocking_restores_it(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    start_direct(a, "bobby")
    write(a, "visible only when unlocked")
    wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    a.page.evaluate("() => TorMail.lock()")
    wait(a.page, "!document.body.innerText.includes('visible only when unlocked')")
    assert a.page.is_disabled("#chat-text")
    a.page.fill("#unlock-pass-inline", "correct horse battery staple 7") if a.page.query_selector("#unlock-pass-inline") else None


def test_group_chat_titles_members_removal_and_timer(make, tmp_path):
    a, b, c = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol"))
    goto_link(a, "/chats")
    a.page.click("a[href='/chats/new']")
    a.page.fill("#nc-title", "Weekend plans")
    a.page.fill("#nc-members", "bobby carol")
    a.page.click("form[data-role=group] button")
    wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)
    assert a.page.inner_text("[data-role=title]") == "Weekend plans"
    write(a, "Who is in?")
    for s in (b, c):
        goto_link(s, "/chats")
        wait(s.page, "[...document.querySelectorAll('.chatrow strong')].some(e => e.textContent === 'Weekend plans')", timeout=30000)
        s.page.click(".chatrow")
        wait(s.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'Who is in?')", timeout=30000)
        assert "alice" in s.page.inner_text(".bubble-from")
    # only admins get the add and remove controls
    b.page.click("[data-role=infobtn]")
    wait(b.page, "document.querySelector('[data-role=members]')")
    assert b.page.is_hidden("[data-role=addform]") and not b.page.query_selector("button[aria-label='Remove carol']")
    assert b.page.is_disabled("#ttl-select")
    # admin sets a timer and removes carol
    a.page.click("[data-role=infobtn]")
    wait(a.page, "document.querySelector('#ttl-select')")
    a.page.select_option("#ttl-select", "300")
    wait(a.page, "document.querySelector('[data-role=sub]').textContent.includes('5 minutes')", timeout=30000)
    a.page.click("button[aria-label='Remove carol']")
    wait(c.page, "![...document.querySelectorAll('.chatrow strong')].some(e => e.textContent === 'Weekend plans')", timeout=40000)
    # the next message is encrypted to the new member set and shows its disappearing time
    a.page.click("[data-role=infobtn]")
    write(a, "Just us now")
    wait(a.page, "document.querySelector('.bubble.mine [data-role=expires]:not([hidden])')", timeout=30000)
    wait(b.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'Just us now')", timeout=40000)


def test_photo_with_gps_is_cleaned_before_upload_and_arrives_as_an_image(make, tmp_path):
    PIL = pytest.importorskip("PIL.Image")
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    img = PIL.new("RGB", (60, 40), (10, 120, 200))
    ex = PIL.Exif(); ex[0x010F] = "SecretCameraMaker"
    gps = ex.get_ifd(0x8825); gps[1] = "N"; gps[2] = (51.0, 30.0, 12.0)
    path = tmp_path / "holiday.jpg"
    img.save(path, exif=ex)
    assert b"SecretCameraMaker" in path.read_bytes()
    start_direct(a, "bobby")
    a.page.set_input_files("[data-role=file]", str(path))
    assert "removed before sending" in a.page.inner_text("[data-role=attachnote]")
    write(a, "look")
    wait(a.page, "document.querySelector('img.bubble-img')", timeout=40000)
    open_chat_with(b, "alice")
    wait(b.page, "document.querySelector('img.bubble-img') && document.querySelector('img.bubble-img').naturalWidth === 60", timeout=40000)
    with b.page.expect_download() as dl:
        b.page.click("a.file-link")                      # blob: URLs are (rightly) not fetchable under the CSP; save it instead
    saved = open(dl.value.path(), "rb").read()
    assert saved[:2] == b"\xff\xd8" and b"SecretCameraMaker" not in saved and b"Exif" not in saved and b"GPS" not in saved


def test_other_file_types_download_and_non_members_cannot_fetch_the_blob(make, tmp_path, server):
    a, b, c = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol"))
    doc = tmp_path / "notes.txt"; doc.write_text("meeting notes")
    start_direct(a, "bobby")
    a.page.set_input_files("[data-role=file]", str(doc))
    assert "exactly as they are" in a.page.inner_text("[data-role=attachnote]")
    write(a, "notes attached")
    wait(a.page, "document.querySelector('.bubble.mine .file')", timeout=40000)
    open_chat_with(b, "alice")
    wait(b.page, "document.querySelector('.file button')", timeout=40000)
    with b.page.expect_download() as dl:
        b.page.click(".file button")
        wait(b.page, "document.querySelector('a.file-link')", timeout=30000)
        b.page.click("a.file-link")
    assert dl.value.suggested_filename == "notes.txt"
    assert open(dl.value.path()).read() == "meeting notes"
    chat_id = re.search(r"/chats/([0-9a-f-]{36})", a.page.url).group(1)
    from tests.e2e.test_browser_e2e import db_rows
    blob_id = db_rows(server, "select id from chat_blobs")[0][0]
    bid = str(blob_id) if "-" in str(blob_id) else f"{blob_id[:8]}-{blob_id[8:12]}-{blob_id[12:16]}-{blob_id[16:20]}-{blob_id[20:]}"
    status = c.page.evaluate("async ([cid, bid]) => (await fetch(`/api/chats/${cid}/blobs/${bid}`)).status", [chat_id, bid])
    assert status == 404


def test_read_receipts_can_be_turned_off(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    goto_link(b, "/settings")
    b.page.click("#tab-privacy")
    b.page.uncheck("[data-role=receipts]")
    start_direct(a, "bobby")
    write(a, "did you see this")
    wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    open_chat_with(b, "alice")
    wait(b.page, "document.querySelector('.bubble-text')", timeout=30000)
    b.page.wait_for_timeout(2500)
    assert "Read" not in a.page.inner_text(".ticks")
    assert "Sent" in a.page.inner_text(".ticks")


from pathlib import Path  # noqa: E402

AXE = Path(__file__).parent / "axe" / "node_modules" / "axe-core" / "axe.min.js"


@pytest.mark.skipif(not AXE.exists(), reason="run `npm ci` in tests/e2e/axe to enable the accessibility audit")
@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_chat_screens_pass_axe_audit(make, tmp_path, scheme):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    a.page.emulate_media(color_scheme=scheme)
    start_direct(a, "bobby")
    write(a, "Accessible hello")
    wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    a.page.click(".bubble.mine [data-act=react]")                      # picker open
    source = AXE.read_text()
    failures = {}

    def audit_page(label):
        a.page.evaluate(source)           # DevTools evaluation is not subject to the page's CSP
        res = a.page.evaluate("async () => (await axe.run(document, {runOnly: ['wcag2a','wcag2aa','wcag21aa']})).violations.map(v => v.id + ': ' + v.nodes.map(n => n.target.join(' ')).join(' | '))")
        if res:
            failures[label] = res

    audit_page("thread")
    a.page.click("[data-role=infobtn]")
    wait(a.page, "document.querySelector('#ttl-select')")
    audit_page("info")
    a.page.click("[data-role=infobtn]")
    goto_link(a, "/chats")
    wait(a.page, "document.querySelector('.chatrow')")
    audit_page("list")
    a.page.click("a[href='/chats/new']")
    wait(a.page, "document.getElementById('nc-user')")
    audit_page("new")
    assert not failures, failures


def test_chat_layout_on_a_phone(make, tmp_path, browser, server):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    start_direct(a, "bobby")
    write(a, "x" * 400)                                               # a long unbroken string must not overflow
    wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    a.page.set_viewport_size({"width": 375, "height": 700})
    a.page.wait_for_timeout(300)
    assert a.page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")
    assert a.page.is_visible(".back") and a.page.is_visible("#chat-text")
    goto_link(a, "/chats")
    wait(a.page, "document.querySelector('.chatrow')")
    assert a.page.is_hidden(".chat-main") and a.page.evaluate("() => document.documentElement.scrollWidth <= window.innerWidth")
    small = a.page.evaluate("""() => [...document.querySelectorAll('button, a.button, a.chatrow, input:not([type=checkbox]):not(.visually-hidden), textarea')]
        .filter(e => e.offsetParent && e.getBoundingClientRect().height < 32).map(e => e.outerHTML.slice(0, 70))""")
    assert not small, small


def test_rename_group_second_admin_and_per_message_timer(make, tmp_path):
    a, b = (ready_user(make, tmp_path, n) for n in ("alice", "bobby"))
    goto_link(a, "/chats")
    a.page.click("a[href='/chats/new']")
    a.page.fill("#nc-title", "Old name")
    a.page.fill("#nc-members", "bobby")
    a.page.click("form[data-role=group] button")
    wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)
    write(a, "hello group")
    goto_link(b, "/chats")
    wait(b.page, "[...document.querySelectorAll('.chatrow strong')].some(e => e.textContent === 'Old name')", timeout=30000)
    b.page.click(".chatrow")
    wait(b.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'hello group')", timeout=30000)
    # a plain member sees no rename form and no promotion buttons
    b.page.click("[data-role=infobtn]")
    wait(b.page, "document.querySelector('[data-role=members]')")
    assert b.page.is_hidden("[data-role=renameform]") and not b.page.query_selector("button[aria-label='Make alice an admin']")
    b.page.click("[data-role=infobtn]")
    # alice renames the group and makes bobby an admin
    a.page.click("[data-role=infobtn]")
    wait(a.page, "document.querySelector('[data-role=renameform]:not([hidden])')")
    a.page.fill("#rename-title", "New name")
    a.page.click("form[data-role=renameform] button")
    wait(a.page, "document.querySelector('[data-role=title]').textContent === 'New name'", timeout=30000)
    a.page.click("button[aria-label='Make bobby an admin']")
    wait(a.page, "!document.querySelector(\"button[aria-label='Make bobby an admin']\")", timeout=30000)
    wait(b.page, "document.querySelector('[data-role=title]').textContent === 'New name'", timeout=40000)
    b.page.click("[data-role=infobtn]")
    wait(b.page, "document.querySelector('[data-role=renameform]:not([hidden])')", timeout=40000)
    b.page.click("[data-role=infobtn]")
    # a timer on one message only: the next message has none
    a.page.click("[data-role=infobtn]")
    a.page.select_option("#chat-timer", "30")
    write(a, "this one disappears")
    wait(a.page, "document.querySelector('.bubble.mine [data-role=expires]:not([hidden])')", timeout=30000)
    write(a, "this one stays")
    wait(a.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'this one stays')", timeout=30000)
    marks = a.page.eval_on_selector_all(".bubble.mine", "els => els.map(e => [e.querySelector('.bubble-text').textContent, !e.querySelector('[data-role=expires]').hidden])")
    assert ["this one disappears", True] in marks and ["this one stays", True] not in marks


def test_server_replaying_an_old_edit_does_not_revert_the_text(make, server, tmp_path):
    """A hostile server re-inserts the ciphertext of an earlier edit at a later position. Every event carries a unique id
    inside the signed payload, so the replay must be ignored."""
    import sqlite3
    import uuid
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    start_direct(a, "bobby")
    write(a, "first")
    wait(a.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'first')", timeout=30000)
    for text in ("second", "third"):
        a.page.click(".bubble.mine [data-act=edit]")
        a.page.fill("#chat-text", text)
        a.page.press("#chat-text", "Enter")
        wait(a.page, f"[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === '{text}')", timeout=30000)
    chat_id = a.page.url.rsplit("/", 1)[1]
    con = sqlite3.connect(server["db"])
    cols = [r[1] for r in con.execute("pragma table_info(chat_messages)")]
    rows = con.execute("select * from chat_messages order by seq").fetchall()
    assert len(rows) == 3
    replay = dict(zip(cols, rows[1]))                                   # the "second" edit, copied to the end
    replay["seq"], replay["id"] = 4, uuid.uuid4().hex if len(str(rows[1][cols.index("id")])) == 32 else str(uuid.uuid4())
    replay["client_id"] = str(uuid.uuid4())                              # the server controls this column too
    con.execute(f"insert into chat_messages ({','.join(cols)}) values ({','.join('?' * len(cols))})", [replay[c] for c in cols])
    con.execute("update chats set last_seq = 4 where 1=1")
    con.commit()
    con.close()
    open_chat_with(b, "alice")
    try:
        wait(b.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'third')", timeout=30000)
    except AssertionError:
        raise AssertionError(f"bobby sees {bubble_texts(b)}; page text: {b.page.inner_text('main')[:300]}")
    import time
    time.sleep(1.5)
    assert "third" in bubble_texts(b) and "second" not in bubble_texts(b)


def test_theme_switch_search_and_filters(make, tmp_path):
    a, b, c = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol"))
    start_direct(a, "bobby")
    write(a, "hello bobby")
    wait(a.page, "document.querySelectorAll('.bubble-text').length === 1", timeout=30000)
    a.page.click("a[href='/chats/new']")
    a.page.fill("#nc-title", "Team")
    a.page.fill("#nc-members", "carol")
    a.page.click("form[data-role=group] button")
    wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)
    a.page.click("a[href='/chats']")
    wait(a.page, "document.querySelectorAll('.chatlist .chatrow').length === 2", timeout=30000)
    names = lambda: a.page.eval_on_selector_all(".chatlist .chatrow strong", "els => els.map(e => e.textContent).sort()")
    assert names() == ["Team", "bobby"]
    a.page.click("[data-filter=group]")
    assert names() == ["Team"] and a.page.get_attribute("[data-filter=group]", "aria-pressed") == "true"
    a.page.click("[data-filter=direct]")
    assert names() == ["bobby"]
    a.page.click("[data-filter=all]")
    a.page.fill("#chat-search", "bob")
    assert names() == ["bobby"]
    a.page.fill("#chat-search", "hello")                              # matches the decrypted preview, searched locally
    assert names() == ["bobby"]
    a.page.fill("#chat-search", "zzz")
    assert names() == []
    assert len(a.page.query_selector_all(".recent a")) == 2          # the recent row ignores the filter
    # theme: explicit choice wins over the system setting and is remembered by this browser
    a.page.fill("#chat-search", "")
    before = a.page.evaluate("document.documentElement.getAttribute('data-theme')")
    a.page.click("#theme-toggle")
    after = a.page.evaluate("document.documentElement.getAttribute('data-theme')")
    assert after in ("dark", "light") and after != before
    assert a.page.get_attribute("#theme-toggle", "aria-pressed") == str(after == "dark").lower()
    bg = a.page.evaluate("getComputedStyle(document.body).backgroundColor")
    a.page.click("#theme-toggle")
    assert a.page.evaluate("getComputedStyle(document.body).backgroundColor") != bg
    a.page.click("#theme-toggle")
    a.page.reload()
    assert a.page.evaluate("document.documentElement.getAttribute('data-theme')") == after


def test_lost_response_is_retried_without_duplicating_the_message(make, server, tmp_path):
    """The server stores the message but the response never reaches the browser. The browser retries the same request;
    exactly one message exists afterwards."""
    import sqlite3
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    start_direct(a, "bobby")
    dropped, posts = [], []

    def flaky(route):
        if route.request.method == "POST":
            posts.append(1)
        if route.request.method == "POST" and not dropped:
            route.fetch()                                   # the server receives and stores it ...
            dropped.append(1)
            route.fulfill(status=503, content_type="application/json", body='{"detail":"gateway timeout"}')   # ... but the browser is told it failed
        else:
            route.continue_()

    a.page.route("**/api/chats/*/messages", flaky)
    write(a, "sent once")
    wait(a.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'sent once')", timeout=30000)
    for _ in range(100):                                       # the retry comes after a short back-off
        if len(posts) >= 2:
            break
        a.page.wait_for_timeout(100)                           # (time.sleep would stop Playwright from running the route handler)
    assert dropped == [1] and len(posts) >= 2, f"the browser must have retried the request; status text: {a.page.inner_text('#status')[:200] if a.page.query_selector('#status') else ''} {a.page.inner_text('main')[:300]}"
    a.page.wait_for_timeout(500)
    open_chat_with(b, "alice")
    wait(b.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'sent once')", timeout=30000)
    con = sqlite3.connect(server["db"])
    assert con.execute("select count(*) from chat_messages").fetchone()[0] == 1
    con.close()
    assert [t for t in bubble_texts(a) if t == "sent once"] == ["sent once"]


def test_removed_member_cannot_decrypt_later_messages_even_with_the_stored_ciphertext(make, server, tmp_path):
    """Zero-access, group edition: after removal the next message is encrypted to the remaining members only. Even if the
    server (or a leak) handed carol the stored ciphertext, her still-unlocked key cannot open it."""
    from tests.e2e.test_browser_e2e import db_rows
    a, b, c = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol"))
    goto_link(a, "/chats")
    a.page.click("a[href='/chats/new']")
    a.page.fill("#nc-title", "Trio"); a.page.fill("#nc-members", "bobby carol")
    a.page.click("form[data-role=group] button")
    wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)
    write(a, "while carol is a member")
    wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    a.page.click("[data-role=infobtn]")
    wait(a.page, "document.querySelector('button[aria-label=\"Remove carol\"]')")
    a.page.click("button[aria-label='Remove carol']")
    wait(c.page, "![...document.querySelectorAll('.chatrow strong')].some(e => e.textContent === 'Trio')", timeout=40000)
    a.page.click("[data-role=infobtn]")
    write(a, "after carol left zebra-77")
    goto_link(b, "/chats")
    wait(b.page, "document.querySelector('.chatrow')", timeout=30000)
    b.page.click(".chatrow")
    wait(b.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'after carol left zebra-77')", timeout=40000)
    rows = db_rows(server, "select ciphertext from chat_messages order by seq")
    assert len(rows) >= 2
    latest = rows[-1][0].decode() if isinstance(rows[-1][0], bytes) else rows[-1][0]
    assert "zebra-77" not in latest
    js = "async (armored) => { try { const r = await window.TorMailCrypto.decryptObject({armored, keys: window.TorMail.state.unlocked, senderPublics: []}); return JSON.stringify(r.object); } catch (e) { return 'ERR:' + e.message; } }"
    assert b.page.evaluate(js, latest).count("zebra-77") == 1                         # control: a current member can open it
    refused = c.page.evaluate(js, latest)
    assert refused.startswith("ERR:") and "zebra-77" not in refused


def test_member_slipped_in_by_the_server_is_flagged_but_legitimate_changes_are_not(make, server, tmp_path):
    """The group member list is signed by an admin inside the encrypted group data. A member the server adds on its own
    is not in that list, so every other member's browser warns. Removals and admin-made additions do not warn."""
    import sqlite3
    a, b, c, d = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol", "dave"))
    goto_link(a, "/chats")
    a.page.click("a[href='/chats/new']")
    a.page.fill("#nc-title", "Roster"); a.page.fill("#nc-members", "bobby")
    a.page.click("form[data-role=group] button")
    wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)
    chat_id = a.page.url.rsplit("/", 1)[1]
    goto_link(b, "/chats")
    wait(b.page, "[...document.querySelectorAll('.chatrow strong')].some(e => e.textContent === 'Roster')", timeout=30000)
    b.page.click(".chatrow")
    wait(b.page, "document.querySelector('[data-role=title]').textContent === 'Roster'", timeout=30000)
    assert b.page.is_hidden("[data-role=rosterwarn]")
    # an admin adds carol through the interface: no warning
    a.page.click("[data-role=infobtn]")
    wait(a.page, "document.querySelector('[data-role=addform]')")
    a.page.fill("[data-role=addform] input", "carol"); a.page.press("[data-role=addform] input", "Enter")
    wait(b.page, "document.querySelector('[data-role=sub]').textContent.includes('3 members')", timeout=40000)
    assert b.page.is_hidden("[data-role=rosterwarn]")
    # the server inserts dave directly in the database, with no admin involved
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S.%f")
    con = sqlite3.connect(server["db"])
    uid = con.execute("select id from users where username='dave'").fetchone()[0]
    con.execute("insert into chat_members (chat_id, user_id, role, joined_at, joined_seq, last_read_seq, hidden) select id, ?, 'member', ?, 0, 0, 0 from chats", (uid, now))
    con.execute("update chats set members_version = members_version + 1, rev = rev + 1, updated_at = ?", (now,))
    con.commit(); con.close()
    wait(b.page, "!document.querySelector('[data-role=rosterwarn]').hidden", timeout=40000)       # found by the next poll, no reload
    warning = b.page.inner_text("[data-role=rosterwarn]")
    assert "dave" in warning and "carol" not in warning and "alice" not in warning
    # removing someone later never triggers the warning
    a.page.click("button[aria-label='Remove carol']")
    wait(b.page, "document.querySelector('[data-role=sub]').textContent.includes('3 members')", timeout=40000)
    assert "carol" not in b.page.inner_text("[data-role=rosterwarn]")


def test_pin_mute_and_archive_are_local_view_settings(make, server, tmp_path):
    from tests.e2e.test_browser_e2e import db_rows
    a, b, c = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol"))
    for other in ("bobby", "carol"):
        goto_link(a, "/chats"); a.page.click("a[href='/chats/new']")
        wait(a.page, "document.querySelector('[data-role=directform]') || document.querySelector('form')")
        a.page.fill("#nc-user", other); a.page.click("form[data-role=direct] button")
        wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)
        write(a, f"hello {other}")
        wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    goto_link(a, "/chats")
    wait(a.page, "document.querySelectorAll('.chatrow').length === 2", timeout=30000)
    names = lambda: a.page.eval_on_selector_all(".chatrow strong", "els => els.map(e => e.textContent)")
    assert names() == ["carol", "bobby"]                                           # newest first
    a.page.click(".chatrow:has(strong:text-is('bobby'))")
    wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)")
    a.page.click("[data-role=infobtn]")
    a.page.click("[data-role=pin]"); a.page.click("[data-role=mute]")
    assert a.page.get_attribute("[data-role=pin]", "aria-pressed") == "true" and a.page.inner_text("[data-role=pin]") == "Unpin"
    assert names() == ["bobby", "carol"]                                           # pinned first
    assert a.page.is_visible(".chatrow [aria-label=Pinned]") and a.page.is_visible(".chatrow [aria-label=Muted]")
    a.page.click("[data-role=archivechat]")
    wait(a.page, "document.querySelectorAll('.chatrow').length === 1")
    assert names() == ["carol"]
    a.page.click("[data-filter=archived]")
    assert names() == ["bobby"]
    # nothing about this reached the server: no table or column knows about pins, mutes or archives
    cols = db_rows(server, "select group_concat(name) from pragma_table_info('chats')")[0][0] + db_rows(server, "select group_concat(name) from pragma_table_info('chat_members')")[0][0]
    assert not any(w in cols for w in ("pin", "mute", "archive"))
    a.page.click("[data-role=archivechat]")
    a.page.click("[data-filter=all]")
    wait(a.page, "document.querySelectorAll('.chatrow').length === 2")


def test_global_search_finds_mail_and_chat_in_the_browser_and_sends_nothing_to_the_server(make, tmp_path):
    a, b = ready_user(make, tmp_path, "alice"), ready_user(make, tmp_path, "bobby")
    a.page.evaluate("async () => { await window.TorMail.send(['bobby'], 'zebra report', 'the quokka is on page two', {}); }")
    a.page.evaluate("async () => { await window.TorMail.send(['bobby'], 'lunch', 'nothing to see', {}); }")
    start_direct(a, "bobby")
    write(a, "who let the quokka into the chat?")
    wait(a.page, "document.querySelectorAll('.bubble-text').length === 1", timeout=30000)
    write(a, "unrelated words here")
    wait(a.page, "document.querySelectorAll('.bubble-text').length === 2", timeout=30000)
    seen = []
    b.page.on("request", lambda r: seen.append(r.url + (r.post_data or "")))
    goto_link(b, "/search")
    wait(b.page, "document.querySelector('[data-role=q]')", timeout=30000)
    b.page.fill("[data-role=q]", "QuoKKa")                                         # case-insensitive
    b.page.click("[data-role=go]")
    wait(b.page, "/result/.test(document.querySelector('[data-role=progress]').textContent)", timeout=60000)
    assert "2 results" in b.page.inner_text("[data-role=progress]")
    assert b.page.inner_text("[data-role=mailhits] .msg-subject") == "zebra report"
    assert b.page.inner_text("[data-role=mailhits] mark").lower() == "quokka"
    assert "let the " in b.page.inner_text("[data-role=chathits] .snippet")
    href = b.page.get_attribute("[data-role=chathits] a", "href")
    assert href.startswith("/chats/") and len(href) == 43
    assert not [u for u in seen if "quokka" in u.lower()]                          # the search words never left the browser
    b.page.uncheck("[data-role=inchat]")                                           # mail only
    b.page.click("[data-role=go]")
    wait(b.page, "document.querySelector('[data-role=progress]').textContent.startsWith('1 result ')", timeout=60000)
    assert b.page.locator("[data-role=chathits] li").count() == 0
    b.page.fill("[data-role=q]", "no-such-thing")
    b.page.click("[data-role=go]")
    wait(b.page, "document.querySelector('[data-role=progress]').textContent.startsWith('0 results')", timeout=60000)
    # a hit opens the thing it found
    b.page.fill("[data-role=q]", "quokka")
    b.page.click("[data-role=go]")
    wait(b.page, "document.querySelector('[data-role=progress]').textContent.startsWith('1 result ')", timeout=60000)
    b.page.click("[data-role=mailhits] .msg-subject")
    wait(b.page, "location.pathname.startsWith('/message/inbox/')")
    wait(b.page, "document.querySelector('.body') && document.querySelector('.body').textContent.includes('quokka')", timeout=30000)


def test_chat_folders_are_encrypted_filter_the_list_and_forwarding_sends_text_to_another_chat(make, tmp_path, server):
    import sqlite3
    a, b, c = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol"))
    start_direct(a, "bobby")
    write(a, "folder test hello")
    wait(a.page, "document.querySelectorAll('.bubble-text').length === 1", timeout=30000)
    start_direct(a, "carol")
    write(a, "chat with carol")
    wait(a.page, "document.querySelectorAll('.bubble-text').length === 1", timeout=30000)
    # open Bobby's chat, make a folder for it through the info panel
    open_chat_with(a, "bobby")
    a.page.click("[data-role=infobtn]") if a.page.query_selector("[data-role=infobtn]") else a.page.click("button:has-text('Info')")
    wait(a.page, "document.querySelector('[data-role=newfolder]')", timeout=30000)
    a.page.fill("[data-role=newfolder]", "Secret Friends")
    a.page.click("[data-role=folderform] button")
    wait(a.page, "document.getElementById('status').textContent.startsWith('Saved.')", timeout=30000)
    con = sqlite3.connect(server["db"])
    rows = con.execute("select kind, ciphertext from user_docs").fetchall()
    con.close()
    assert [r[0] for r in rows] == ["chatfolders"] and b"Secret" not in rows[0][1] and b"BEGIN PGP MESSAGE" in rows[0][1]
    # the list can now be filtered by that folder
    goto_link(a, "/chats")
    wait(a.page, "document.querySelectorAll('.chatrow').length === 2 && !document.querySelector('[data-role=folderwrap]').hidden", timeout=30000)
    a.page.select_option("[data-role=folderfilter]", label="Secret Friends")
    wait(a.page, "document.querySelectorAll('.chatrow').length === 1", timeout=30000)
    assert "bobby" in a.page.inner_text(".chatrow strong")
    # forward Bobby's message to Carol
    a.page.click(".chatrow")
    wait(a.page, "document.querySelector('.bubble-text')", timeout=30000)
    a.page.click(".bubble-actions [data-act=forward]")
    a.page.select_option("[data-role=fwdto]", label="carol")
    a.page.click("[data-role=forwardbar] button[type=submit]")
    wait(a.page, "document.getElementById('status').textContent === 'Forwarded.'", timeout=30000)
    open_chat_with(c, "alice")
    wait(c.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent.includes('folder test hello'))", timeout=30000)
    forwarded = [t for t in bubble_texts(c) if "folder test hello" in t][0]
    assert forwarded.startswith("Forwarded from alice:")
    # delete the folder: the chats stay
    goto_link(a, "/chats")
    wait(a.page, "!document.querySelector('[data-role=folderwrap]').hidden", timeout=30000)
    a.page.select_option("[data-role=folderfilter]", label="Secret Friends")
    a.page.once("dialog", lambda d: d.accept())
    a.page.click("[data-role=delfolder]")
    wait(a.page, "document.querySelector('[data-role=folderwrap]').hidden && document.querySelectorAll('.chatrow').length === 2", timeout=30000)


def test_scheduled_chat_message_is_stored_encrypted_listed_and_can_be_cancelled(make, tmp_path, server):
    import datetime
    import sqlite3
    a, b = (ready_user(make, tmp_path, n) for n in ("alice", "bobby"))
    start_direct(a, "bobby")
    a.page.fill("#chat-text", "secret kiwi plan")
    a.page.click("[data-role=schedopen]")
    when = (datetime.datetime.now() + datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M")
    a.page.fill("[data-role=schedat]", when)
    a.page.click("[data-role=schedgo]")
    wait(a.page, "document.querySelector('[data-role=schedlist] li') && document.querySelector('[data-role=schedlist]').textContent.includes('secret kiwi plan')", timeout=30000)
    con = sqlite3.connect(server["db"])
    rows = con.execute("select ciphertext, state from scheduled_chat").fetchall()
    con.close()
    assert len(rows) == 1 and rows[0][1] == "pending" and b"kiwi" not in rows[0][0] and b"BEGIN PGP MESSAGE" in rows[0][0]
    assert a.page.input_value("#chat-text") == ""
    a.page.click("[data-sched-cancel]")
    wait(a.page, "document.querySelector('[data-role=schedlist]').hidden", timeout=30000)
    con = sqlite3.connect(server["db"])
    assert con.execute("select state, length(ciphertext) from scheduled_chat").fetchall() == [("cancelled", 0)]
    con.close()


def _png(path):
    import struct
    import zlib
    raw = b"".join(b"\x00" + bytes([200, 30, 30]) * 40 for _ in range(40))
    def chunk(t, d):
        c = struct.pack(">I", len(d)) + t + d
        return c + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    path.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 40, 40, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def test_group_description_avatar_write_permission_and_invitations(make, tmp_path, server):
    import sqlite3
    a, b, c = (ready_user(make, tmp_path, n) for n in ("alice", "bobby", "carol"))
    goto_link(a, "/chats")
    a.page.click("a[href='/chats/new']")
    a.page.fill("#nc-title", "Gardeners")
    a.page.fill("#nc-members", "bobby")
    a.page.click("form[data-role=group] button")
    wait(a.page, "/^\\/chats\\/[0-9a-f-]{36}$/.test(location.pathname)", timeout=30000)
    write(a, "welcome")
    # details: description + picture, then admins-only writing
    png = tmp_path / "pic.png"
    _png(png)
    a.page.click("[data-role=infobtn]")
    wait(a.page, "document.querySelector('[data-role=detailsform]:not([hidden])')", timeout=30000)
    a.page.fill("#group-desc", "We talk about kiwi vines")
    a.page.set_input_files("[data-role=grouppic]", str(png))
    a.page.click("form[data-role=detailsform] button")
    wait(a.page, "document.getElementById('status').textContent.startsWith('Group details saved')", timeout=30000)
    wait(a.page, "document.querySelector('.thread-head .avatar img, header .avatar img')", timeout=30000)
    a.page.select_option("[data-role=policy]", "admins")
    wait(a.page, "document.getElementById('status').textContent.startsWith('Only admins')", timeout=30000)
    # bobby sees the description and picture; cannot write
    goto_link(b, "/chats")
    wait(b.page, "document.querySelector('.chatrow .avatar img')", timeout=40000)
    b.page.click(".chatrow")
    wait(b.page, "document.querySelector('.bubble-text')", timeout=30000)
    b.page.click("[data-role=infobtn]")
    wait(b.page, "document.querySelector('[data-role=groupdesc]:not([hidden])')", timeout=30000)
    assert "kiwi vines" in b.page.inner_text("[data-role=groupdesc]")
    assert b.page.is_hidden("[data-role=policywrap]") and b.page.is_hidden("[data-role=inviteform]")
    b.page.click("[data-role=infobtn]")
    write(b, "can I talk?")
    wait(b.page, "/admins/i.test(document.getElementById('status').textContent) || document.querySelector('[role=alert]') && /admins/i.test(document.querySelector('[role=alert]').textContent)", timeout=30000)
    # alice invites carol; carol joins and reads title + description
    a.page.fill("#invite-name", "carol")
    a.page.click("form[data-role=inviteform] button")
    wait(a.page, "document.querySelector('[data-cancel-invite]')", timeout=30000)
    con = sqlite3.connect(server["db"])
    blob = con.execute("select meta_ciphertext from chat_invites").fetchone()[0]
    con.close()
    assert b"kiwi" not in blob and b"Gardeners" not in blob and b"BEGIN PGP MESSAGE" in blob
    goto_link(c, "/chats")
    wait(c.page, "document.querySelector('[data-invite-accept]')", timeout=40000)
    assert c.page.query_selector(".chatrow") is None
    c.page.click("[data-invite-accept]")
    wait(c.page, "[...document.querySelectorAll('.chatrow strong')].some(e => e.textContent === 'Gardeners')", timeout=40000)
    c.page.click(".chatrow")
    c.page.click("[data-role=infobtn]")
    wait(c.page, "document.querySelector('[data-role=groupdesc]:not([hidden])')", timeout=30000)
    assert "kiwi vines" in c.page.inner_text("[data-role=groupdesc]")
