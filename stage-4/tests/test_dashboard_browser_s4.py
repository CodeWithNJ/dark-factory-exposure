"""Single headless-browser Playwright check for Stage 4 /dashboard.

Verifies the dashboard contract in Stage 4 with accepted exposures (`overdue=false`,
`weight=0`), severity amendments changing `fix_by`, ecosystem filtering, and refresh.

Run (with Playwright Python in buildathon venv):
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 ~/df/starfield-buildathon-2026/.venv/bin/python -B stage-4/tests/test_dashboard_browser_s4.py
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
        hdrs["Idempotency-Key"] = f"dash4-{uuid.uuid4().hex}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(r, timeout=5.0) as resp:
        raw = resp.read()
        return resp.status, json.loads(raw.decode("utf-8")) if raw else None


def main() -> int:
    feed, scanner, ops, t1 = "dash4-feed", "dash4-scan", "dash4-ops", "dash4-t1"
    deployments = [
        {"deployment_id": f"d{i:02d}", "team_id": "t1", "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
        for i in range(1, 21)
    ]
    req("POST", "/_test/reset", {
        "teams": [{"team_id": "t1", "token": t1}],
        "deployments": deployments,
        "feed_token": feed,
        "scanner_token": scanner,
        "ops_token": ops,
    })

    for eco, ver in [("plain", "1.0.0"), ("wren", "1.0.0-alpha"), ("heron", "1.0"), ("crane", "1.0~1")]:
        req("POST", "/releases", {"ecosystem": eco, "package": "pkg", "version": ver, "day": 0}, token=feed)
        req("POST", "/advisories", {
            "advisory_id": f"ADV-{eco}",
            "ecosystem": eco,
            "package": "pkg",
            "ranges": [{"introduced": ver, "fixed": None}],
            "severity": 92 if eco == "heron" else 60,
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

    # Advance to day 10 (heron fix_by=8 so overdue!), accept d01/ADV-heron until day 20, amend plain severity to 95
    req("POST", "/advisories/ADV-plain/amendments", {"day": 10, "severity": 95}, token=feed)
    req("POST", "/acceptances", {"deployment_id": "d01", "advisory_id": "ADV-heron", "until": 20, "day": 10}, token=t1)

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

        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))

        def on_request(request):
            u = urllib.parse.urlparse(request.url)
            if u.scheme in ("http", "https") and u.netloc != allowed_netloc:
                bad_requests.append(f"external request: {request.url}")

        page.on("request", on_request)
        page.on("requestfailed", lambda r: bad_requests.append(f"failed request: {r.url} ({r.failure})"))

        resp = page.goto(f"{BASE_URL}/dashboard", wait_until="networkidle")
        assert resp is not None and resp.status == 200

        for tid in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
            loc = page.get_by_test_id(tid)
            assert loc.count() == 0 or not loc.first.is_visible(), f"{tid} visible before open"
        err_loc = page.get_by_test_id("dashboard-error")
        assert err_loc.count() == 0 or not err_loc.first.is_visible()
        assert not console_errors

        for bad_tok in ("wrong-token", t1):
            page.get_by_test_id("dashboard-token").fill(bad_tok)
            page.get_by_test_id("dashboard-open").click()
            page.wait_for_timeout(300)
            assert err_loc.first.is_visible()
            assert len(err_loc.first.inner_text().strip()) > 0
            for tid in ("summary-day", "summary-open-exposures", "summary-overdue", "summary-exploited-open", "summary-risk"):
                loc = page.get_by_test_id(tid)
                assert loc.count() == 0 or not loc.first.is_visible()

        console_errors.clear()

        page.get_by_test_id("dashboard-token").fill(ops)
        page.get_by_test_id("dashboard-open").click()
        page.get_by_test_id("summary-day").wait_for(state="visible", timeout=5000)

        assert err_loc.count() == 0 or not err_loc.first.is_visible()
        assert page.get_by_test_id("summary-day").inner_text().strip() == str(api_summary["day"])
        assert page.get_by_test_id("summary-open-exposures").inner_text().strip() == str(api_summary["open_exposures"])
        assert page.get_by_test_id("summary-overdue").inner_text().strip() == str(api_summary["overdue"])
        assert page.get_by_test_id("summary-exploited-open").inner_text().strip() == str(api_summary["exploited_open"])
        assert page.get_by_test_id("summary-risk").inner_text().strip() == str(api_summary["risk"])

        opts = page.get_by_test_id("exposures-ecosystem").locator("option").evaluate_all(
            "els => els.map(e => e.value)"
        )
        assert set(opts) == {"", "plain", "wren", "heron", "crane"} and len(opts) == 5

        def check_rows(expected_exps: list[dict]):
            container = page.get_by_test_id("exposures")
            row_testids = container.locator(":scope > *").evaluate_all(
                "els => els.map(e => e.getAttribute('data-testid'))"
            )
            expected_ids = [f"exposure-{e['deployment_id']}/{e['advisory_id']}" for e in expected_exps]
            assert row_testids == expected_ids
            for e in expected_exps[:12]:
                base_tid = f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                assert page.get_by_test_id(f"{base_tid}-package").inner_text().strip() == f"{e['ecosystem']} {e['package']}"
                assert page.get_by_test_id(f"{base_tid}-version").inner_text().strip() == e["version"]
                assert page.get_by_test_id(f"{base_tid}-due").inner_text().strip() == str(e["fix_by"])
                exp_state = "exploited" if e["exploited"] else ("overdue" if e["overdue"] else "open")
                assert page.get_by_test_id(f"{base_tid}-state").inner_text().strip() == exp_state

        check_rows(api_all_50["exposures"])

        # Filter to heron: d01/ADV-heron was accepted so its state must be "open", while d02/ADV-heron is "overdue"!
        page.get_by_test_id("exposures-ecosystem").select_option("heron")
        page.wait_for_timeout(300)
        check_rows(api_heron_50["exposures"])
        assert page.get_by_test_id("exposure-d01/ADV-heron-state").inner_text().strip() == "open"
        assert page.get_by_test_id("exposure-d02/ADV-heron-state").inner_text().strip() == "overdue"

        # Flag heron exploited on day 11 and click refresh -> preserves ecosystem filter and updates exploited count & row states
        req("POST", "/advisories/ADV-heron/exploited", {"day": 11, "since": 5}, token=feed)
        _, api_summary2 = req("GET", "/summary", token=ops)
        _, api_heron_after = req("GET", "/exposures?ecosystem=heron&limit=50", token=ops)

        page.get_by_test_id("dashboard-refresh").click()
        page.wait_for_timeout(400)
        assert page.get_by_test_id("exposures-ecosystem").input_value() == "heron"
        assert page.get_by_test_id("summary-day").inner_text().strip() == str(api_summary2["day"])
        assert page.get_by_test_id("summary-exploited-open").inner_text().strip() == str(api_summary2["exploited_open"])
        assert page.get_by_test_id("summary-risk").inner_text().strip() == str(api_summary2["risk"])
        check_rows(api_heron_after["exposures"])

        overflow = page.evaluate("document.documentElement.scrollWidth > window.innerWidth + 2")
        assert not overflow, "horizontal overflow detected on 1280x800 viewport"

        browser.close()

    assert not console_errors, f"console errors: {console_errors}"
    assert not page_errors, f"page errors: {page_errors}"
    assert not bad_requests, f"bad/external requests: {bad_requests}"
    print("Stage 4 dashboard browser check PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
