"""The operator page in a real browser."""
import sqlite3

import pytest

from tests.e2e.test_browser_e2e import LOGIN_PW, audit, make, wait  # noqa: F401  (fixtures)
from tests.e2e.test_chat_ui import AXE
from tests.e2e.test_ui_flows import ui_register

pytestmark = pytest.mark.e2e


def promote(server, name, role="owner"):
    con = sqlite3.connect(server["db"])
    con.execute("update users set is_admin = 1, admin_role = ? where username = ?", (role, name))
    con.commit(); con.close()


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_operator_page_manages_accounts_and_is_hidden_from_others(make, server, scheme):
    a, b = make("alice"), make("bobby")
    ui_register(a); ui_register(b)
    promote(server, "alice")
    b.page.goto(b.base + "/inbox")
    assert not b.page.is_visible("#nav-admin")
    b.page.goto(b.base + "/admin")
    wait(b.page, "document.querySelector('#view').textContent.length > 0")
    assert not b.page.query_selector(".admin")                              # not an operator: the page does not load

    a.page.emulate_media(color_scheme=scheme)
    a.page.goto(a.base + "/inbox")
    wait(a.page, "!document.getElementById('nav-admin').hidden")
    a.page.click("#nav-admin a")
    wait(a.page, "document.querySelector('.admin .tile-value')")
    page_text = a.page.inner_text(".admin")
    assert "Registered" in page_text and "Owner" in page_text and "OK (" in page_text
    tabs = a.page.eval_on_selector_all("[role=tab]", "els => els.map(e => e.textContent)")
    assert tabs == ["Dashboard", "Users", "Security", "Health", "Delivery", "Backups", "Releases", "Federation", "Audit log", "Administrators"]
    if AXE.exists():
        a.page.evaluate(AXE.read_text())
        res = a.page.evaluate("async () => (await axe.run(document, {runOnly: ['wcag2a','wcag2aa','wcag21aa']})).violations.map(v => v.id + ': ' + v.nodes.map(n => n.target.join(' ')).join(' | '))")
        assert not res, res

    a.page.click("#admintab-users")
    wait(a.page, "document.querySelectorAll('.admin table.data tbody tr').length >= 2")
    a.page.fill("#admin-q", "bo"); a.page.press("#admin-q", "Enter")
    wait(a.page, "document.querySelectorAll('.admin table.data tbody tr').length === 1")
    a.page.click("text=Details")
    wait(a.page, "document.querySelector('.admin .detail h3')")
    # suspend goes through a confirmation dialog; cancelling changes nothing
    a.page.click("text=Suspend account")
    wait(a.page, "document.querySelector('dialog.confirm').open")
    a.page.click("[data-role=dlgcancel]")
    assert b.page.evaluate("fetch('/api/auth/me').then(r => r.status)") == 200
    a.page.click("text=Suspend account")
    wait(a.page, "document.querySelector('dialog.confirm').open")
    a.page.click("[data-role=dlgok]")
    wait(a.page, "document.querySelector('.admin .detail').textContent.includes('Restore account')")
    assert b.page.evaluate("fetch('/api/auth/me').then(r => r.status)") == 401   # their session ended
    a.page.click("text=Restore account")
    wait(a.page, "document.querySelector('dialog.confirm').open")
    a.page.click("[data-role=dlgok]")
    wait(a.page, "document.querySelector('.admin .detail').textContent.includes('Suspend account')")
    # delete needs the typed username
    a.page.click("text=Delete account")
    wait(a.page, "document.querySelector('dialog.confirm').open")
    assert a.page.is_disabled("[data-role=dlgok]")
    a.page.fill("#admin-dlg-typed", "bobby")
    assert a.page.is_disabled("[data-role=dlgok]")               # the typed name alone is not enough: the password is needed too
    a.page.fill("#admin-dlg-pw", "x")
    assert not a.page.is_disabled("[data-role=dlgok]")
    a.page.click("[data-role=dlgcancel]")

    a.page.click("#admintab-audit")
    wait(a.page, "document.querySelector('.admin table.data') && document.querySelector('.admin').textContent.includes('account suspend')")
    assert "Verified" in a.page.inner_text(".admin")
    a.page.click("#admintab-dashboard")
    wait(a.page, "document.querySelector('.admin .tile-value')")
    a.page.click("text=Close registration")
    wait(a.page, "document.querySelector('dialog.confirm').open")
    a.page.click("[data-role=dlgok]")
    wait(a.page, "document.body.textContent.includes('Open registration')")
    c = make("carol")
    c.page.goto(c.base + "/register")
    c.page.fill("#reg-user", "carol"); c.page.fill("#reg-pass", "correct horse 7 battery"); c.page.fill("#reg-pass2", "correct horse 7 battery")
    c.page.click("button[data-role=submit]")
    wait(c.page, "document.querySelector('#status').textContent.toLowerCase().includes('closed')", timeout=60000)


def test_a_support_administrator_sees_only_the_sections_of_that_role(make, server):
    a = make("sam")
    ui_register(a)
    promote(server, "sam", "support")
    a.page.goto(a.base + "/inbox")
    wait(a.page, "!document.getElementById('nav-admin').hidden")
    a.page.click("#nav-admin a")
    wait(a.page, "document.querySelector('[role=tab]')")
    assert a.page.eval_on_selector_all("[role=tab]", "els => els.map(e => e.textContent)") == ["Dashboard", "Users", "Health"]
    a.page.click("#admintab-users")
    wait(a.page, "document.querySelector('.admin table.data')")
    a.page.click("text=Details")
    wait(a.page, "document.querySelector('.admin .detail h3')")
    text = a.page.inner_text(".admin .detail")
    assert "Delete account" not in text and "Sign out everywhere" not in text    # buttons for rights the role lacks are not offered


def test_administrator_with_an_authenticator_signs_in_with_the_code(make, server):
    import time

    from app.security import totp
    a = make("sam")
    ui_register(a)
    secret = totp.new_secret()
    con = sqlite3.connect(server["db"])
    con.execute("update users set is_admin = 1, admin_role = 'owner', totp_secret = ? where username = 'sam'", (secret,))
    con.commit(); con.close()
    a.page.evaluate("fetch('/api/auth/logout', {method: 'POST', headers: {'X-CSRF-Token': document.cookie}})")   # may fail; the cookie is cleared below
    a.ctx.clear_cookies()
    a.page.goto(a.base + "/login")
    a.page.fill("#login-user", "sam"); a.page.fill("#login-pass", LOGIN_PW)
    assert a.page.is_hidden("#login-code")
    a.page.click("button[type=submit]")
    wait(a.page, "!document.querySelector('[data-role=mfa]').hidden")                    # appears only after the password was accepted
    a.page.fill("#login-code", "000000")
    a.page.click("button[type=submit]")
    wait(a.page, "document.body.textContent.includes('Invalid username or password')")
    assert "/login" in a.page.url
    a.page.fill("#login-code", totp._code(secret, int(time.time() // 30)))
    a.page.click("button[type=submit]")
    wait(a.page, "location.pathname !== '/login'", timeout=30000)


def test_federation_section_adds_and_approves_a_server_by_fingerprint(make, server):
    import base64
    import hashlib
    from app.federation.identity import ServerIdentity, public_b64
    a = make("alice")
    ui_register(a)
    promote(server, "alice")
    peer = ServerIdentity.generate()
    pub = hashlib.sha256(b"peer").digest()
    onion = base64.b32encode(pub + hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2] + b"\x03").decode().lower() + ".onion"
    a.page.goto(a.base + "/admin")
    wait(a.page, "document.querySelector('#admintab-federation')")
    a.page.click("#admintab-federation")
    wait(a.page, "document.body.textContent.includes('Off on this server')")
    assert "No remote servers yet" in a.page.inner_text(".admin")
    a.page.fill("[aria-label='Onion address']", onion)
    a.page.fill("[aria-label='Public identity key']", public_b64(peer.public_raw))
    a.page.click("form.inline button[type=submit]")
    wait(a.page, "document.querySelector('dialog.confirm').open")
    a.page.fill("#admin-dlg-pw", LOGIN_PW)
    a.page.click("[data-role=dlgok]")
    wait(a.page, "document.querySelector('.admin table.data tbody td') && document.querySelector('.admin table.data tbody').textContent.includes('pending')")
    a.page.get_by_role("button", name="Approve", exact=True).click()
    wait(a.page, "document.querySelector('dialog.confirm').open")
    assert a.page.is_disabled("[data-role=dlgok]")                              # approval needs the typed fingerprint
    a.page.fill("#admin-dlg-typed", peer.fingerprint)
    a.page.fill("#admin-dlg-pw", LOGIN_PW)
    a.page.click("[data-role=dlgok]")
    wait(a.page, "document.querySelector('.admin table.data tbody').textContent.includes('trusted')")
