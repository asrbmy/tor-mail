"""The operator page in a real browser."""
import sqlite3

import pytest

from tests.e2e.test_browser_e2e import audit, make, wait  # noqa: F401  (fixtures)
from tests.e2e.test_chat_ui import AXE
from tests.e2e.test_ui_flows import ui_register

pytestmark = pytest.mark.e2e


def promote(server, name):
    con = sqlite3.connect(server["db"])
    con.execute("update users set is_admin = 1 where username = ?", (name,))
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
    assert "OK (" in page_text and "Accounts" in page_text and "None recorded" in page_text
    if AXE.exists():
        a.page.evaluate(AXE.read_text())
        res = a.page.evaluate("async () => (await axe.run(document, {runOnly: ['wcag2a','wcag2aa','wcag21aa']})).violations.map(v => v.id + ': ' + v.nodes.map(n => n.target.join(' ')).join(' | '))")
        assert not res, res

    a.page.fill("#admin-q", "bo"); a.page.press("#admin-q", "Enter")
    wait(a.page, "document.querySelectorAll('.admin-user').length === 1")
    a.page.click(".admin-user button")
    wait(a.page, "document.querySelector('.admin-user').textContent.includes('suspended')")
    assert b.page.evaluate("fetch('/api/auth/me').then(r => r.status)") == 401   # their session ended
    a.page.click(".admin-user button")
    wait(a.page, "!document.querySelector('.admin-user').textContent.includes('suspended')")
    a.page.click("[data-role=regtoggle]")
    wait(a.page, "document.querySelector('[data-role=regtoggle]').textContent === 'Open registration'")
    c = make("carol")
    c.page.goto(c.base + "/register")
    c.page.fill("#reg-user", "carol"); c.page.fill("#reg-pass", "correct horse 7 battery"); c.page.fill("#reg-pass2", "correct horse 7 battery")
    c.page.click("button[data-role=submit]")
    wait(c.page, "document.querySelector('#status').textContent.toLowerCase().includes('closed')", timeout=60000)
