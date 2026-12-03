"""Browser end-to-end tests: a real uvicorn server driven by Playwright.

Skipped automatically when Playwright or a browser is unavailable. Uses the installed
Microsoft Edge / Chrome when present, otherwise Playwright's bundled Chromium.
"""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Iterator

import httpx
import pytest

playwright_api = pytest.importorskip("playwright.sync_api")

import uvicorn  # noqa: E402

import backend.app as app_module  # noqa: E402

XSS = "<img src=x onerror=window.__xss=1>"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def server_url() -> Iterator[str]:
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app_module.app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(f"{url}/api/dashboard/state", timeout=0.5).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    else:
        pytest.fail("uvicorn did not start")
    yield url
    server.should_exit = True
    thread.join(timeout=5)


@pytest.fixture(scope="module")
def browser():
    with playwright_api.sync_playwright() as p:
        launched = None
        for kwargs in ({"channel": "msedge"}, {"channel": "chrome"}, {}):
            try:
                launched = p.chromium.launch(**kwargs)
                break
            except Exception:  # noqa: BLE001 - try the next browser
                continue
        if launched is None:
            pytest.skip("No Chromium-based browser available for Playwright")
        yield launched
        launched.close()


@pytest.fixture
def page(browser, server_url):
    context = browser.new_context(viewport={"width": 1440, "height": 1000})
    pg = context.new_page()
    pg.errors = []
    pg.on("pageerror", lambda exc: pg.errors.append(str(exc)))
    # Expected 4xx responses (e.g. a deliberate wrong password) are logged by the browser as
    # "Failed to load resource"; those are asserted on explicitly instead.
    pg.on(
        "console",
        lambda msg: msg.type == "error" and not msg.text.startswith("Failed to load resource") and pg.errors.append(msg.text),
    )
    pg.on("dialog", lambda dialog: (pg.errors.append(f"unexpected dialog: {dialog.message}"), dialog.dismiss()))
    pg.goto(server_url)
    pg.wait_for_selector("#wsStatus[data-state=live]", timeout=10_000)
    yield pg
    context.close()


def new_session(pg, label: str = "E2E") -> str:
    pg.click("#newSessionBtn")
    pg.wait_for_function("() => document.querySelector('#sessionSelect').selectedOptions[0]?.textContent.includes('Interactive-Tester')")
    return pg.eval_on_selector("#sessionSelect", "el => el.value")


def test_dashboard_boots_cleanly(page) -> None:
    assert page.title().startswith("MirageNet")
    page.wait_for_function("() => !document.body.classList.contains('booting')")
    assert page.locator("#honeyfilesList .honey-item").count() == 5
    assert page.locator("#sessionSelect option").count() >= 1
    assert page.errors == []


def test_terminal_command_flows_through_the_whole_ui(page) -> None:
    new_session(page)
    page.fill("#terminalInput", "cat /opt/secrets/aws_credentials.txt")
    page.press("#terminalInput", "Enter")
    page.wait_for_selector(".term-line.term-alert:has-text('CNR-AWS-9041')")
    page.wait_for_selector(".toast:has-text('Canary CNR-AWS-9041 tripped')")
    page.wait_for_function("() => document.querySelector('#gaugeScore').textContent === '92'")
    assert page.text_content("#latestRiskBadge") == "Critical"
    assert "T1552.001" in page.text_content("#aiMitre")
    page.click(".seg-btn[data-scope=session]")
    assert page.locator("#eventsFeed .tl-item").count() == 1
    # history recall
    page.focus("#terminalInput")
    page.keyboard.press("ArrowUp")
    assert page.input_value("#terminalInput") == "cat /opt/secrets/aws_credentials.txt"
    assert page.errors == []


def test_scenario_updates_timeline_and_evidence_chain(page) -> None:
    new_session(page)
    before = page.locator("#evidenceList .block").count()
    page.click("[data-scenario=recon]")
    page.wait_for_selector(".toast:has-text('Reconnaissance finished')", timeout=15_000)
    page.wait_for_function(f"() => document.querySelectorAll('#evidenceList .block').length >= {min(before + 4, 30)}")
    page.click(".seg-btn[data-scope=session]")
    assert page.locator("#eventsFeed .tl-item").count() == 4
    page.click("#verifyEvidenceBtn")
    page.wait_for_selector(".toast:has-text('Evidence chain verified')")
    assert page.get_attribute("#kpiIntegrity", "data-ok") == "true"
    assert page.errors == []


def test_untrusted_text_is_never_rendered_as_html(page, server_url) -> None:
    httpx.post(f"{server_url}/api/sessions", json={"tester_label": XSS, "source_ip": "203.0.113.9"})
    page.wait_for_function("() => [...document.querySelectorAll('#sessionSelect option')].some(o => o.textContent.includes('<img'))")
    new_session(page)
    page.fill("#terminalInput", XSS)
    page.press("#terminalInput", "Enter")
    page.wait_for_selector(".tl-input:has-text('onerror')")
    page.click(".tab[data-tab=adminTab]")
    page.fill("#decoyUser", XSS)
    page.click("#decoyAdminForm button[type=submit]")
    page.wait_for_selector(".admin-result")
    time.sleep(0.5)
    assert page.locator("main img, #toastStack img").count() == 0
    assert page.evaluate("() => window.__xss") is None
    assert page.errors == []


def test_rbac_sign_in_and_decrypt(page) -> None:
    new_session(page)
    page.fill("#terminalInput", "whoami")
    page.press("#terminalInput", "Enter")
    page.wait_for_selector("#evidenceList .block")

    page.locator("#evidenceList .block .btn").last.click()
    page.wait_for_selector(".toast:has-text('Admin sign-in needed')")
    page.wait_for_selector("#authModal:not(.hidden)")

    page.click("[data-user=soc_admin]")
    page.fill("#authPass", "wrong-password")
    page.click("#authSubmit")
    page.wait_for_selector(".auth-msg.err")

    page.fill("#authPass", "MirageAdmin!2026")
    page.click("#authSubmit")
    page.wait_for_selector("#authModal.hidden", state="attached")
    assert "SOC Lead" in page.text_content("#authRoleBadge")

    page.locator("#evidenceList .block .btn").last.click()
    page.wait_for_selector("#decryptModal:not(.hidden)")
    page.wait_for_function("() => document.querySelector('#decryptContent').textContent.includes('\"raw_input\": \"whoami\"')")
    page.keyboard.press("Escape")
    page.wait_for_selector("#decryptModal.hidden", state="attached")
    assert page.errors == []


def test_report_modal_and_session_close(page) -> None:
    sid = new_session(page)
    page.click("[data-scenario=sqli_admin]")
    page.wait_for_selector(".toast:has-text('SQL injection finished')", timeout=15_000)
    page.click("#generateReportBtn")
    page.wait_for_selector("#reportModal:not(.hidden)")
    assert f"RPT-{sid}" in page.text_content("#reportMeta")
    assert "T1190" in page.text_content("#reportContent")
    page.click("#reportModal .btn[data-close]")
    page.wait_for_selector("#reportModal.hidden", state="attached")

    page.click("#closeSessionBtn")
    page.wait_for_selector(".toast:has-text('Session closed')")
    assert page.is_disabled("#terminalInput")
    assert page.is_disabled("[data-scenario=recon]")
    assert page.errors == []


def test_mobile_layout_has_no_horizontal_overflow(browser, server_url) -> None:
    context = browser.new_context(viewport={"width": 390, "height": 844})
    pg = context.new_page()
    pg.goto(server_url)
    pg.wait_for_selector("#wsStatus[data-state=live]")
    overflow = pg.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
    context.close()
    assert overflow <= 1


def test_serverless_conditions_polling_shared_store_and_cold_start(browser, server_url, monkeypatch) -> None:
    """Vercel-like run: no WebSocket, state in (fake) Upstash Redis, and the instance restarts mid-session."""
    from backend.state_store import StateSync
    from tests.test_state_store import FakeUpstash, _cold_start

    fake = FakeUpstash()
    monkeypatch.setattr(
        app_module, "state_sync", StateSync(fake.store(), app_module._components, seed=app_module._seed_demo_session, secret="")
    )
    context = browser.new_context(viewport={"width": 1440, "height": 1000})
    pg = context.new_page()
    errors: list[str] = []
    pg.on("pageerror", lambda exc: errors.append(str(exc)))
    pg.route_web_socket("**/ws/soc", lambda ws: ws.close())  # force the polling path
    pg.goto(server_url)
    pg.wait_for_selector("#wsStatus[data-state=live]")
    assert "shared Redis" in pg.text_content("#storageNote")

    sid = new_session(pg)
    pg.fill("#terminalInput", "cat /opt/secrets/aws_credentials.txt")
    pg.press("#terminalInput", "Enter")
    pg.wait_for_selector(".toast:has-text('Canary CNR-AWS-9041 tripped')")

    _cold_start(fake, monkeypatch)  # every in-process object is gone; only Redis remains

    # Another client acts on the same session; the open page must catch up through polling alone.
    resp = httpx.post(f"{server_url}/api/sessions/{sid}/terminal", json={"command": "cat /var/www/app/.env"})
    assert resp.status_code == 200 and resp.json()["event"]["event_id"] == "EVT-002"
    pg.wait_for_selector(".toast:has-text('Canary CNR-ENV-5502 tripped')", timeout=12_000)
    pg.click(".seg-btn[data-scope=session]")
    assert pg.locator("#eventsFeed .tl-item").count() == 2

    pg.click("#verifyEvidenceBtn")
    pg.wait_for_selector(".toast:has-text('Evidence chain verified')")
    context.close()
    assert errors == []
