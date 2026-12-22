import json
import os
import sys
import tempfile
import threading
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import server
from playwright.sync_api import sync_playwright


def main():
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)
    os.environ["DB"] = db_path
    store = server.Store()
    server.store = store
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"

    def post(path, body, token=None, key=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if key:
            headers["Idempotency-Key"] = key
        r = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers=headers, method="POST")
        with urllib.request.urlopen(r) as resp:
            return resp.status

    try:
        post("/_test/reset", {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1]}],
            "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
        })
        post("/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}, "tok-feed", "r1")
        post("/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                             "ranges": [{"introduced": "1.0", "fixed": None}], "severity": 90, "likelihood": 500, "day": 0}, "tok-feed", "a1")
        post("/deployments/d1/scans", {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "tok-scan", "s1")
        post("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}, "tok-feed", "r2")
        post("/advisories/A1/exploited", {"day": 3, "since": 2}, "tok-feed", "ex1")

        with sync_playwright() as p:
            browser = p.chromium.launch()
            for vp in ({"width": 1280, "height": 800}, {"width": 360, "height": 720}):
                page = browser.new_page(viewport=vp)
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))
                page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
                page.goto(base + "/dashboard")
                assert not page.locator('[data-testid="summary-day"]').is_visible()
                assert not page.locator('[data-testid="dashboard-error"]').is_visible()

                # Open with valid ops token
                page.get_by_test_id("dashboard-token").fill("tok-ops")
                page.get_by_test_id("dashboard-open").click()
                page.get_by_test_id("summary-day").wait_for(state="visible")
                assert page.get_by_test_id("summary-risk").inner_text() == "4500"
                assert page.get_by_test_id("exposure-d1/A1-due").inner_text() == "8"
                assert page.get_by_test_id("exposure-d1/A1-package").inner_text() == "heron libz"
                assert page.get_by_test_id("exposure-d1/A1-state").inner_text() == "exploited"
                assert page.locator("[data-testid=\"exposure-d1/A1\"] .cell-accepted .mobile-label").text_content() == "Accepted: "
                assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")

                # Check as_of=2&known=2 -> not yet known to be exploited on day 2!
                page.get_by_test_id("dashboard-as-of").fill("2")
                page.get_by_test_id("dashboard-known").fill("2")
                page.get_by_test_id("dashboard-refresh").click()
                page.wait_for_function("document.querySelector('[data-testid=\"summary-risk\"]').textContent === '450'")
                assert page.get_by_test_id("exposure-d1/A1-state").inner_text() == "open"

                # Reset day filters
                page.get_by_test_id("dashboard-known").fill("")
                page.get_by_test_id("dashboard-as-of").fill("")
                page.get_by_test_id("dashboard-refresh").click()
                page.wait_for_function("document.querySelector('[data-testid=\"summary-risk\"]').textContent === '4500'")

                # Empty filter hides .table-head / #table-shell
                page.get_by_test_id("exposures-ecosystem").select_option("crane")
                page.locator("#exposures-empty").wait_for(state="visible")
                assert not page.locator(".table-head").is_visible()
                assert page.get_by_test_id("exposures").locator("> *").count() == 0

                assert not errors, errors

                # Invalid known without as_of keeps fleet visible and shows inline error
                page.get_by_test_id("dashboard-known").fill("2")
                page.get_by_test_id("dashboard-refresh").click()
                page.locator("#as-of-error").wait_for(state="visible")
                assert page.get_by_test_id("summary-day").is_visible()

                # Server 422 shows concise error code
                page.get_by_test_id("dashboard-as-of").fill("999")
                page.get_by_test_id("dashboard-known").fill("")
                page.get_by_test_id("dashboard-refresh").click()
                page.wait_for_function("document.querySelector('#as-of-error').textContent === 'Invalid day filter (validation_failed).'")
                page.get_by_test_id("dashboard-as-of").fill("")

                # Bad token clears summary and shows error
                page.get_by_test_id("dashboard-known").fill("")
                page.get_by_test_id("dashboard-token").fill("tok-t1")
                page.get_by_test_id("dashboard-open").click()
                page.get_by_test_id("dashboard-error").wait_for(state="visible")
                assert not page.get_by_test_id("summary-day").is_visible()
                assert page.evaluate("document.querySelector('[data-testid=\"summary-day\"]').textContent") == ""
                page.close()
            browser.close()
        print("DASHBOARD UI REVIEW CHECK PASSED")
    finally:
        srv.shutdown()
        srv.server_close()
        store.db.close()
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(db_path + ext):
                try:
                    os.remove(db_path + ext)
                except PermissionError:
                    pass


if __name__ == "__main__":
    main()
