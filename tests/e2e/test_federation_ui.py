"""Two real servers, two browsers, a fake Tor: write to name@server.onion, read it on the other side, reply."""
import time

import pytest

from tests.e2e.test_browser_e2e import Session, audit, wait  # noqa: F401  (fixtures)
from tests.e2e.test_chat_ui import bubble_texts, start_direct, write  # noqa: F401
from tests.e2e.test_chat_ui import open_chat_with  # noqa: F401
from tests.e2e.test_ui_flows import goto_link, ui_register
from tests.federation_harness import FakeTor, Instance

pytestmark = pytest.mark.e2e
POW = {"TORMAIL_POW_DIFFICULTY_BITS": "12", "TORMAIL_ALLOW_SERVER_KEY_BACKUP": "true", "TORMAIL_SEND_PER_HOUR": "1000", "TORMAIL_SEND_PER_DAY": "1000"}


@pytest.fixture
def two(tmp_path, browser, audit):  # noqa: F811
    tor = FakeTor()
    a, b = Instance("alpha", tmp_path, tor, POW), Instance("beta", tmp_path, tor, POW)
    a.trust(b)
    b.trust(a)
    a.start()
    b.start()
    sessions = []

    def user(inst, name):
        s = Session(browser, f"http://127.0.0.1:{inst.port}", name, audit)
        sessions.append(s)
        ui_register(s)
        s.page.goto(s.base + "/keys"); s.open_keys(); s.create_key(tmp_path)
        return s
    yield tor, a, b, user
    for s in sessions:
        s.ctx.close()
    a.stop(); b.stop(); tor.stop()


def wait_message(s, text, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        goto_link(s, "/inbox")
        try:
            wait(s.page, f"document.querySelector('.msglist') && document.querySelector('.msglist').textContent.includes('{text}')", timeout=4000)
            return
        except AssertionError:
            time.sleep(1)
    raise AssertionError("message never arrived: " + text)


def test_write_read_and_reply_across_servers(two):
    tor, a, b, user = two
    alice, bobby = user(a, "alice"), user(b, "bobby")
    goto_link(alice, "/compose")
    alice.page.fill("#compose-to", f"bobby@{b.onion}")
    alice.page.fill("#compose-subject", "across the onion")
    alice.page.fill("#compose-body", "a body only bobby may read")
    alice.page.click("button[data-role=send]")
    try:
        wait(alice.page, "document.getElementById('status').textContent.startsWith('Queued for')", timeout=20000)   # not "Delivered": it is queued
    except AssertionError:
        raise AssertionError("status: " + alice.page.inner_text("#status"))

    goto_link(alice, "/sent")
    wait(alice.page, "document.querySelector('.msg-link')", timeout=30000)
    alice.page.click(".msg-link")
    wait(alice.page, "document.querySelector('[data-role=trust]') && document.querySelector('[data-role=trust]').textContent.includes('bobby@')", timeout=60000)
    end = time.time() + 60
    while "delivered to their server" not in alice.page.inner_text("[data-role=trust]") and time.time() < end:
        alice.page.reload(); alice.page.wait_for_timeout(2000)               # the state updates when the other server confirms
    wait(alice.page, "document.querySelector('[data-role=trust]').textContent.includes('delivered to their server (this does not mean it was read)')", timeout=60000)

    wait_message(bobby, "across the onion")
    bobby.page.click(".msg-link")
    wait(bobby.page, "document.querySelector('pre.body') && document.querySelector('pre.body').textContent.includes('a body only bobby may read')", timeout=60000)
    trust = bobby.page.inner_text("[data-role=trust]")
    assert "From another server" in trust and a.onion in trust
    assert "Signature valid" in trust                                    # alpha's key was fetched through beta's server over Tor
    assert f"alice@{a.onion}" in bobby.page.inner_text("[data-role=from]")
    assert "Sender mismatch" not in trust

    bobby.page.click("[data-role=reply]")
    wait(bobby.page, "location.pathname === '/compose'")
    assert bobby.page.input_value("#compose-to") == f"alice@{a.onion}"
    bobby.page.fill("#compose-body", "reply from beta")
    bobby.page.click("button[data-role=send]")
    try:
        wait(bobby.page, "document.getElementById('status').textContent.startsWith('Queued for')", timeout=20000)
    except AssertionError:
        raise AssertionError("status: " + bobby.page.inner_text("#status") + " | to=" + bobby.page.input_value("#compose-to"))
    wait_message(alice, "across the onion")                                 # the reply keeps the subject (Re: ...)
    alice.page.click(".msg-link")
    wait(alice.page, "document.querySelector('pre.body') && document.querySelector('pre.body').textContent.includes('reply from beta')", timeout=60000)
    assert "Signature valid" in alice.page.inner_text("[data-role=trust]")

    assert set(tor.requested) <= {a.onion, b.onion}                          # only the two onion names ever left the servers
    for inst in (a, b):                                                      # neither server's database ever held the plaintext
        data = inst.db_path.read_bytes()
        assert b"a body only bobby may read" not in data and b"reply from beta" not in data and b"across the onion" not in data


def test_chat_across_servers_live_and_signed(two):
    tor, a, b, user = two
    alice, bobby = user(a, "alice"), user(b, "bobby")
    start_direct(alice, f"bobby@{b.onion}")
    write(alice, "hello over the onion")
    wait(alice.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'hello over the onion')", timeout=60000)

    wait(alice.page, "document.querySelector('.bubble.mine [data-role=ticks]') && document.querySelector('.bubble.mine [data-role=ticks]').textContent.includes('Delivered to their server')", timeout=60000)
    assert "Read" not in alice.page.inner_text(".bubble.mine [data-role=ticks]")          # delivered to their server is not "read"

    # bobby has his chat list open: the message arrives through federation and the long poll wakes him
    goto_link(bobby, "/chats")
    wait(bobby.page, "document.querySelector('.chatrow .badge:not([hidden])')", timeout=60000)
    assert f"alice@{a.onion}" in bobby.page.inner_text(".chatrow strong")          # a remote person is shown with their server
    bobby.page.click(".chatrow")
    wait(bobby.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'hello over the onion')", timeout=60000)
    assert bobby.page.eval_on_selector_all("[data-role=warn]", "els => els.filter(e => !e.hidden).length") == 0     # signature valid, no sender mismatch

    write(bobby, "hi alice, from beta")
    wait(alice.page, "[...document.querySelectorAll('.bubble-text')].some(e => e.textContent === 'hi alice, from beta')", timeout=60000)
    assert bubble_texts(alice) == ["hello over the onion", "hi alice, from beta"]
    for inst in (a, b):
        data = inst.db_path.read_bytes()
        assert b"hello over the onion" not in data and b"hi alice, from beta" not in data


def test_chat_attachment_across_servers_downloads_and_decrypts(two, tmp_path):
    tor, a, b, user = two
    alice, bobby = user(a, "alice"), user(b, "bobby")
    doc = tmp_path / "plan.txt"
    doc.write_text("the secret plan")
    start_direct(alice, f"bobby@{b.onion}")
    alice.page.set_input_files("[data-role=file]", str(doc))
    write(alice, "plan attached")
    wait(alice.page, "document.querySelector('.bubble.mine .file')", timeout=60000)
    open_chat_with(bobby, f"alice@{a.onion}")
    wait(bobby.page, "document.querySelector('.file button')", timeout=60000)
    with bobby.page.expect_download() as dl:
        bobby.page.click(".file button")
        wait(bobby.page, "document.querySelector('a.file-link')", timeout=30000)
        bobby.page.click("a.file-link")
    assert dl.value.suggested_filename == "plan.txt" and open(dl.value.path()).read() == "the secret plan"
    for inst in (a, b):
        assert b"the secret plan" not in inst.db_path.read_bytes()
