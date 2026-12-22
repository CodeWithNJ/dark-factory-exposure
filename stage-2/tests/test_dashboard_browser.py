"""Single headless-browser Playwright check for Stage 2 /dashboard.

Verifies:
- No console errors, pageerrors, failed requests, or external-host requests
- Pre-open: no summary-* or exposure-* visible
- Invalid/non-ops token: dashboard-error visible, no fleet shown
- Valid ops token: summary-* exact decimal integers matching GET /summary
- exposures-ecosystem select has 5 options ("", plain, wren, heron, crane)
- exposures container shows first 50 matching exposures in exact order with all testids
- dashboard-refresh preserves token & chosen ecosystem filter and reflects updated state
- No horizontal overflow / broken layout

Run (with Playwright Python in PATH or buildathon venv):
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 ~/df/starfield-buildathon-2026/.venv/bin/python -B stage-2/tests/test_dashboard_browser.py
"""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
import urllib.request
import uuid

from playwright.sync_api import sync_playwright


BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:8080").rstrip("/")


def req(method: str, path: str, body: object = None, *, token: str | None = None):
    hdrs: dict[str, str] = {}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if method in ("POST", "PUT", "PATCH") and not path.startswith("/_test/"):
        hdrs["Idempotency-Key"] = f"dash-{uuid.uuid4().hex}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(r, timeout=5.0) as resp:
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8")) if raw else None


def main() -> int:
    feed, scanner, ops, t1 = "dash-feed", "dash-scan", "dash-ops", "dash-t1"
    st, _ = req("POST", "/_test/reset", {
        "teams": [{"team_id": "t1", "token": t1}],
        "deployments": [
            {"deployment_id": f"d{i:02d}", "team_id": "t1", "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3]}
            for i in range(1, 21)
        ],
        "feed_token": feed,
        "scanner_token": scanner,
        "ops_token": ops,
    })
    assert st == 204

    # Create > 50 exposures across all 4 ecosystems (20 deployments * 4 packages = 80 exposures)
    for eco, v1, v2 in [
        ("plain", "1.0.0", "1.1.0"),
        ("wren", "1.0.0-alpha", "1.0.0"),
        ("heron", "1.0", "2.0"),
        ("crane", "1.0~1", "1.0"),
    ]:
        req("POST", "/releases", {"ecosystem": eco, "package": "pkg", "version": v1, "day": 0}, token=feed)
        req("POST", "/releases", {"ecosystem": eco, "package": "pkg", "version": v2, "day": 0}, token=feed)
        req("POST", "/advisories", {
            "advisory_id": f"ADV-{eco}",
            "ecosystem": eco,
            "package": "pkg",
            "ranges": [{"introduced": v1, "fixed": v2}],
            "severity": 90 if eco == "heron" else 60,
            "likelihood": 300,
            "day": 0,
        }, token=feed)

    for i in range(1, 21):
        req("POST", f"/deployments/d{i:02d}/scans", {
            "day": 1,
            "packages": [
                {"ecosystem": "plain", "package": "pkg", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "pkg", "version": "1.0.0-alpha"},
                {"ecosystem": "heron", "package": "pkg", "version": "1.0"},
                {"ecosystem": "crane", "package": "pkg", "version": "1.0~1"},
            ],
        }, token=scanner)

    _, api_summary = req("GET", "/summary", token=ops)
    _, api_all_50 = req("GET", "/exposures?limit=50", token=ops)
    _, api_heron_50 = req("GET", "/exposures?ecosystem=heron&limit=50", token=ops)

    parsed_base = urllib.parse.urlparse(BASE_URL)
    allowed_netloc = parsed_base.netloc

    console_errors: list[str] = []
    page_errors: list[str] = []
    bad_requests: list[str] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1280, "height": 800})
        page = context.new_page()

        def on_console(msg):
            if msg.type == "error":
                console_errors.append(msg.text)

        def on_request(request):
            u = urllib.parse.urlparse(request.url)
            if u.scheme in ("http", "https") and u.netloc != allowed_netloc:
                bad_requests.append(f"external request: {request.url}")

        def on_request_failed(request):
            bad_requests.append(f"failed request: {request.url} ({request.failure})")

        page.on("console", on_console)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.on("request", on_request)
        page.on("requestfailed", on_request_failed)

        resp = page.goto(f"{BASE_URL}/dashboard", wait_until="networkidle")
        assert resp is not None and resp.status == 200, f"GET /dashboard status={resp.status if resp else None}"

        # Pre-open: no summary-* or exposure-* visible; dashboard-error hidden/absent
        for tid in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
            loc = page.get_by_test_id(tid)
            assert loc.count() == 0 or not loc.first.is_visible(), f"{tid} visible before open"
        assert page.locator('[data-testid^="exposure-"]').count() == 0 or not page.locator('[data-testid^="exposure-"]').first.is_visible()
        err_loc = page.get_by_test_id("dashboard-error")
        assert err_loc.count() == 0 or not err_loc.first.is_visible(), "dashboard-error visible initially"
        assert not console_errors, f"initial load console errors: {console_errors}"

        # Invalid token & team token must both show dashboard-error and hide fleet
        for bad_tok in ("wrong-token", t1):
            page.get_by_test_id("dashboard-token").fill(bad_tok)
            page.get_by_test_id("dashboard-open").click()
            page.wait_for_timeout(300)
            assert err_loc.first.is_visible(), f"dashboard-error not visible for {bad_tok}"
            assert len(err_loc.first.inner_text().strip()) > 0
            for tid in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
                loc = page.get_by_test_id(tid)
                assert loc.count() == 0 or not loc.first.is_visible(), f"{tid} visible on error"
            exp_rows = page.locator('[data-testid^="exposure-"]')
            for i in range(exp_rows.count()):
                assert not exp_rows.nth(i).is_visible(), "exposure row visible on error"

        # Clear console_errors caused by expected 401/403 fetches? Wait: browsers log 401/403 to console as resource errors!
        # Let's track JS errors separately vs HTTP auth error during the negative test, then clear console_errors before valid flow!
        console_errors.clear()

        # Valid ops token
        page.get_by_test_id("dashboard-token").fill(ops)
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for(state="visible", timeout=5000)

        assert err_loc.count() == 0 or not err_loc.first.is_visible(), "dashboard-error still visible after valid open"

        # Verify summary numbers
        assert page.get_by_test_id("summary-day").inner_text().strip() == str(api_summary["day"])
        assert page.get_by_test_id("summary-open-exposures").inner_text().strip() == str(api_summary["open_exposures"])
        assert page.get_by_test_id("summary-overdue").inner_text().strip() == str(api_summary["overdue"])
        assert page.get_by_test_id("summary-exploited-open").inner_text().strip() == str(api_summary["exploited_open"])
        assert page.get_by_test_id("summary-risk").inner_text().strip() == str(api_summary["risk"])

        # Verify exposures-ecosystem has 5 options: "", plain, wren, heron, crane
        opts = page.get_by_test_id("exposures-ecosystem").locator("option").evaluate_all(
            "els => els.map(e => e.value)"
        )
        assert set(opts) == {"", "plain", "wren", "heron", "crane"} and len(opts) == 5, f"unexpected options: {opts}"

        # Verify first 50 exposures in exact order
        def check_rows(expected_exps: list[dict]):
            container = page.get_by_test_id("exposures")
            row_testids = container.locator(":scope > *").evaluate_all(
                "els => els.map(e => e.getAttribute('data-testid'))"
            )
            expected_ids = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in expected_exps]
            assert row_testids == expected_ids, f"row order mismatch: got {len(row_testids)} rows"
            for e in expected_exps[:10]:
                base_tid = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                assert page.get_by_test_id(f"{base_tid}-package").inner_text().strip() == f"{e['ecosystem']} {e['package']}"
                assert page.get_by_test_id(f"{base_tid}-version").inner_text().strip() == e["version"]
                assert page.get_by_test_id(f"{base_tid}-due").inner_text().strip() == str(e["fix_by"])
                exp_state = "exploited" if e["exploited"] else ("overdue" if e["overdue"] else "open")
                assert page.get_by_test_id(f"{base_tid}-state").inner_text().strip() == exp_state

        check_rows(api_all_50["exposures"])

        # Filter to heron
        page.get_by_test_id("exposures-ecosystem").select_option("heron")
        page.wait_for_timeout(300)
        check_rows(api_heron_50["exposures"])

        # Mutate backend state (flag ADV-heron exploited on day 10 -> also makes heron exposures overdue since fix_by=1+7=8!)
        req("POST", "/advisories/ADV-heron/exploited", {"day": 10}, token=feed)
        _, api_summary2 = req("GET", "/summary", token=ops)
        _, api_heron_after = req("GET", "/exposures?ecosystem=heron&limit=50", token=ops)

        # Click refresh: must keep token and heron filter, and update data
        page.get_by_test_id("dashboard-refresh").click()
        page.wait_for_timeout(400)
        assert page.get_by_test_id("exposures-ecosystem").input_value() == "heron"
        assert page.get_by_test_id("summary-day").inner_text().strip() == str(api_summary2["day"])
        assert page.get_by_test_id("summary-exploited-open").inner_text().strip() == str(api_summary2["exploited_open"])
        assert page.get_by_test_id("summary-risk").inner_text().strip() == str(api_summary2["risk"])
        check_rows(api_heron_after["exposures"])

        # Check no horizontal overflow
        overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth + 2")
        assert not overflow, "horizontal overflow detected on 1280x800 viewport"

        browser.close()

    assert not console_errors, f"console errors: {console_errors}"
    assert not page_errors, f"page errors: {page_errors}"
    assert not bad_requests, f"bad/external requests: {bad_requests}"
    print("Dashboard browser check PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
