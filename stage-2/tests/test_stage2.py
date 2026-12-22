"""Black-box HTTP acceptance tests for Exposure Stage 2.

Written strictly from stage-1.md and stage-2.md specifications without reading
any implementation code. Exercises only the running service's HTTP endpoints.

Run:
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest stage-2/tests/test_stage2.py
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid


BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:8080").rstrip("/")


def req(
    method: str,
    path: str,
    body: object = None,
    *,
    raw_body: bytes | None = None,
    token: str | None = None,
    idem_key: str | None = None,
    headers: dict[str, str] | None = None,
    base_url: str = BASE_URL,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], object, bytes]:
    url = f"{base_url}{path}"
    hdrs: dict[str, str] = {}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if idem_key is not None:
        hdrs["Idempotency-Key"] = idem_key
    data: bytes | None = raw_body
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    if headers:
        hdrs.update(headers)

    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            parsed = _try_json(raw)
            return resp.status, resp_headers, parsed, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
        parsed = _try_json(raw)
        return exc.code, resp_headers, parsed, raw


def _try_json(raw: bytes) -> object:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return raw.decode("utf-8", errors="replace")


def new_key(prefix: str = "k") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


class ExposureStage2BlackBoxTest(unittest.TestCase):
    FEED = "tok-feed-init"
    SCANNER = "tok-scanner-init"
    OPS = "tok-ops-init"
    T1 = "tok-team-1"
    T2 = "tok-team-2"

    def setUp(self) -> None:
        self.reset_fleet()

    def reset_fleet(
        self,
        teams: list[dict] | None = None,
        deployments: list[dict] | None = None,
    ) -> None:
        if teams is None:
            teams = [
                {"team_id": "t1", "token": self.T1},
                {"team_id": "t2", "token": self.T2},
            ]
        if deployments is None:
            deployments = [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [1, 4]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 2, 4, 6]},
            ]
        status, _, body, _ = req(
            "POST",
            "/_test/reset",
            {
                "teams": teams,
                "deployments": deployments,
                "feed_token": self.FEED,
                "scanner_token": self.SCANNER,
                "ops_token": self.OPS,
            },
        )
        self.assertEqual(status, 204, f"reset failed: {status} {body}")

    def assert_error(self, status: int, body: object, expected_status: int, expected_code: str) -> None:
        self.assertEqual(status, expected_status, f"expected {expected_status}, got {status}: {body}")
        self.assertIsInstance(body, dict, f"error body not JSON object: {body}")
        err = body.get("error")
        self.assertIsInstance(err, dict, f"missing error object: {body}")
        self.assertEqual(err.get("code"), expected_code, f"wrong error code: {body}")
        self.assertIsInstance(err.get("message"), str)
        self.assertTrue(len(err["message"]) > 0)

    # ------------------------------------------------------------------
    # 1. Health, Dashboard HTTP, Auth, Roles, Error Precedence
    # ------------------------------------------------------------------

    def test_health_and_dashboard_no_auth_and_no_external_hosts(self) -> None:
        st, _, _, _ = req("GET", "/health")
        self.assertEqual(st, 200)

        st, hdrs, _, raw = req("GET", "/dashboard")
        self.assertEqual(st, 200)
        ctype = hdrs.get("content-type", "")
        self.assertIn("text/html", ctype)
        html = raw.decode("utf-8", errors="replace")
        # Must load nothing from any other host
        lowered = html.lower()
        for external_marker in ("https://", "http://", "src=\"//", "href=\"//"):
            if external_marker in lowered:
                import re
                urls = re.findall(r"(?:https?:)?//[a-zA-Z0-9._:-]+", lowered)
                for u in urls:
                    host = u.split("//", 1)[1].split(":", 1)[0]
                    if host == "www.w3.org":
                        continue
                    self.assertIn(host, ("localhost", "127.0.0.1"), f"external host in dashboard: {u}")

        for testid in (
            "dashboard-token",
            "dashboard-open",
            "dashboard-refresh",
            "dashboard-error",
            "summary-day",
            "summary-open-exposures",
            "summary-overdue",
            "summary-exploited-open",
            "summary-risk",
            "exposures-ecosystem",
            "exposures",
        ):
            self.assertIn(testid, html, f"missing data-testid={testid} in /dashboard HTML/JS")

    def test_auth_and_role_permissions(self) -> None:
        # Unauthenticated on all protected endpoints
        for method, path, body in [
            ("GET", "/summary", None),
            ("GET", "/exposures", None),
            ("GET", "/deployments/d1", None),
            ("GET", "/advisories/A1", None),
            ("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}),
            ("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 100, "day": 0}),
            ("POST", "/advisories/A1/exploited", {"day": 0}),
            ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}),
            ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 4}),
            ("POST", "/plans", {"day": 0, "slots": 1}),
            ("POST", "/tokens", {"role": "feed", "token": "f2", "day": 0}),
            ("POST", "/yanks", {"package": "libz", "version": "1.0.0", "day": 0}),
            ("POST", "/freezes", {"deployment_id": "d1", "from": 0, "until": 1, "day": 0}),
        ]:
            st, _, b, _ = req(method, path, body, idem_key=new_key())
            self.assert_error(st, b, 401, "unauthenticated")
            st2, _, b2, _ = req(method, path, body, token="unknown-tok", idem_key=new_key())
            self.assert_error(st2, b2, 401, "unauthenticated")

        # Cross-role forbidden checks
        st, _, b, _ = req("POST", "/yanks", {"package": "libz", "version": "1.0.0", "day": 0}, token=self.OPS, idem_key=new_key())
        self.assert_error(st, b, 403, "forbidden")

        st, _, b, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 0, "until": 1, "day": 0}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 403, "forbidden")
        st, _, b, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 0, "until": 1, "day": 0}, token=self.SCANNER, idem_key=new_key())
        self.assert_error(st, b, 403, "forbidden")

        # Another team's deployment is 404 not_found, not 403
        st, _, b, _ = req("GET", "/deployments/d3", token=self.T1)
        self.assert_error(st, b, 404, "not_found")
        st, _, b, _ = req("GET", "/exposures?deployment_id=d3", token=self.T1)
        self.assert_error(st, b, 404, "not_found")
        st, _, b, _ = req("POST", "/freezes", {"deployment_id": "d3", "from": 0, "until": 1, "day": 0}, token=self.T1, idem_key=new_key())
        self.assert_error(st, b, 404, "not_found")

    def test_error_precedence_order(self) -> None:
        # Advance highest day to 10
        st, _, _, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 10}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)

        # 1. token before role/path/body
        st, _, b, _ = req("POST", "/deployments/nope/scans", {"extra": 1}, token="bad")
        self.assert_error(st, b, 401, "unauthenticated")

        # 2. caller role before path/body
        st, _, b, _ = req("POST", "/deployments/nope/scans", {"extra": 1}, token=self.OPS)
        self.assert_error(st, b, 403, "forbidden")

        # 3. path id before body validation / idempotency
        st, _, b, _ = req("POST", "/deployments/nope/scans", {"bad": 1}, token=self.SCANNER)
        self.assert_error(st, b, 404, "not_found")
        st, _, b, _ = req("POST", "/advisories/nope/exploited", {"day": -1}, token=self.FEED)
        self.assert_error(st, b, 404, "not_found")

        # 4. body/header validation before idempotency/stale_time/state
        st, _, b, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token=self.FEED)  # missing Idempotency-Key
        self.assert_error(st, b, 422, "validation_failed")
        st, _, b, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1, "extra": True}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 422, "validation_failed")

        # 5. repeated key before stale_time (including refusal replay!)
        k_refusal = new_key("ref")
        st1, _, b1, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 10}, token=self.FEED, idem_key=k_refusal)
        self.assert_error(st1, b1, 409, "already_released")

        # Advance day to 20
        st, _, _, _ = req("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 20}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)

        # Replay on stale day=10 must return original 409 already_released, not stale_time
        st2, _, b2, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 10}, token=self.FEED, idem_key=k_refusal)
        self.assertEqual(st2, 409)
        self.assertEqual(b2, b1)

        # Same key with different body on stale day=10 -> 409 idempotency_key_reuse, not stale_time
        st3, _, b3, _ = req("POST", "/releases", {"package": "libz", "version": "3.0.0", "day": 10}, token=self.FEED, idem_key=k_refusal)
        self.assert_error(st3, b3, 409, "idempotency_key_reuse")

        # 6. stale_time before state check (unknown_release / already_released)
        st, _, b, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 19}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 409, "stale_time")
        st, _, b, _ = req("POST", "/yanks", {"package": "libz", "version": "9.9.9", "day": 19}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 409, "stale_time")

        # Verify highest day did NOT move above 20, and refusal did not change state
        st, _, summ, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(summ["day"], 20)

    def test_unknown_fields_and_idempotency_key_lengths(self) -> None:
        # Idempotency-Key length 0 and 201 rejected; 1 and 200 accepted
        st, _, b, _ = req("POST", "/releases", {"package": "liba", "version": "1.0.0", "day": 0}, token=self.FEED, idem_key="")
        self.assert_error(st, b, 422, "validation_failed")
        st, _, b, _ = req("POST", "/releases", {"package": "liba", "version": "1.0.0", "day": 0}, token=self.FEED, idem_key="x" * 201)
        self.assert_error(st, b, 422, "validation_failed")

        st, _, _, _ = req("POST", "/releases", {"package": "liba", "version": "1.0.0", "day": 0}, token=self.FEED, idem_key="x")
        self.assertEqual(st, 201)
        st, _, _, _ = req("POST", "/releases", {"package": "liba", "version": "1.0.1", "day": 0}, token=self.FEED, idem_key="y" * 200)
        self.assertEqual(st, 201)

        # Extra field inside nested objects rejected
        st, _, b, _ = req(
            "POST",
            "/advisories",
            {
                "advisory_id": "A1",
                "package": "liba",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.0.1", "extra": 1}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        st, _, b, _ = req(
            "POST",
            "/deployments/d1/scans",
            {"day": 0, "packages": [{"package": "liba", "version": "1.0.0", "extra": 1}]},
            token=self.SCANNER,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Malformed JSON -> 422
        st, _, b, _ = req(
            "POST",
            "/releases",
            raw_body=b"{not json",
            headers={"Content-Type": "application/json"},
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Invalid reset leaves existing state untouched
        st, _, b, _ = req("POST", "/_test/reset", {"teams": []})
        self.assert_error(st, b, 422, "validation_failed")
        st, _, summ, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(st, 200)

    # ------------------------------------------------------------------
    # 2. Ecosystems & Package Identity
    # ------------------------------------------------------------------

    def test_ecosystems_isolation_and_sorting(self) -> None:
        # Omitted ecosystem defaults to plain
        st, _, r1, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(r1["release"], {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 1})

        # Same package name across all 4 ecosystems
        for eco, ver in [("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0-1")]:
            st, _, r, _ = req("POST", "/releases", {"ecosystem": eco, "package": "libz", "version": ver, "day": 1}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)
            self.assertEqual(r["release"]["ecosystem"], eco)

        # Invalid ecosystem
        for bad_eco in ("npm", "pypi", "", None, 123):
            st, _, b, _ = req("POST", "/releases", {"ecosystem": bad_eco, "package": "libz", "version": "2.0.0", "day": 1}, token=self.FEED, idem_key=new_key())
            self.assert_error(st, b, 422, "validation_failed")

        # Scanning unreleased in crane fails even though released in plain/wren/heron
        st, _, b, _ = req(
            "POST",
            "/deployments/d1/scans",
            {"day": 1, "packages": [{"ecosystem": "crane", "package": "libz", "version": "1.0.0"}]},
            token=self.SCANNER,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 409, "unknown_release")

        # Duplicate (ecosystem, package) in scan -> 422
        st, _, b, _ = req(
            "POST",
            "/deployments/d1/scans",
            {
                "day": 1,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                ],
            },
            token=self.SCANNER,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Scan all 4 ecosystems simultaneously; verify package sort order (crane, heron, plain, wren)
        st, _, dep, _ = req(
            "POST",
            "/deployments/d1/scans",
            {
                "day": 2,
                "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"package": "libz", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "libz", "version": "1.0"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
                ],
            },
            token=self.SCANNER,
            idem_key=new_key(),
        )
        self.assertEqual(st, 200)
        pkgs = dep["deployment"]["packages"]
        self.assertEqual(
            [(p["ecosystem"], p["package"]) for p in pkgs],
            [("crane", "libz"), ("heron", "libz"), ("plain", "libz"), ("wren", "libz")],
        )

        # Advisory in wren does not expose crane/heron/plain
        st, _, adv, _ = req(
            "POST",
            "/advisories",
            {
                "advisory_id": "ADV-WREN",
                "ecosystem": "wren",
                "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 80,
                "likelihood": 500,
                "day": 2,
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 201)
        self.assertEqual(adv["advisory"]["ecosystem"], "wren")

        st, _, exps, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(len(exps["exposures"]), 1)
        self.assertEqual(exps["exposures"][0]["ecosystem"], "wren")
        self.assertEqual(exps["exposures"][0]["advisory_id"], "ADV-WREN")

        # Filter exposures by ecosystem
        st, _, ex_crane, _ = req("GET", "/exposures?ecosystem=crane", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(ex_crane["exposures"], [])

        st, _, ex_wren, _ = req("GET", "/exposures?ecosystem=wren", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(len(ex_wren["exposures"]), 1)

        st, _, b, _ = req("GET", "/exposures?ecosystem=invalid", token=self.OPS)
        self.assert_error(st, b, 422, "validation_failed")

    # ------------------------------------------------------------------
    # 3. Version Syntax & Semantics Across All 4 Ecosystems
    # ------------------------------------------------------------------

    def test_plain_versions(self) -> None:
        for bad in ("1.0", "1.0.0.0", "01.0.0", "1.02.0", "1.0.0-alpha", "1.0.0+1", "1000000000.0.0", "1.2.a"):
            st, _, b, _ = req("POST", "/releases", {"ecosystem": "plain", "package": "p", "version": bad, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assert_error(st, b, 422, "validation_failed")

        # 9-digit number ok; 1.10.0 > 1.9.0
        for v in ("0.0.0", "1.9.0", "1.10.0", "999999999.0.0"):
            st, _, _, _ = req("POST", "/releases", {"ecosystem": "plain", "package": "p", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)

    def test_wren_versions_and_equality(self) -> None:
        # Invalid wren versions
        for bad in (
            "1.0",
            "1.0.0-",
            "1.0.0+",
            "1.0.0-01",       # numeric pre-release with leading zero
            "1.0.0-1000000000",  # > 9 digits numeric
            "1.0.0-a..b",
            "1.0.0+a..b",
            "1.0.0-a_b",
            "1.0.0+a_b",
            "1.0.0-" + "a" * 60,  # > 64 chars total
        ):
            st, _, b, _ = req("POST", "/releases", {"ecosystem": "wren", "package": "w", "version": bad, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assert_error(st, b, 422, "validation_failed")

        # Exact 64 chars is allowed; alphanumeric pre-release starting with 0 like 01a is allowed
        v64 = "1.0.0-" + "a" * 58
        self.assertEqual(len(v64), 64)
        for v in (v64, "1.0.0-01a", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha-1", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0+build.01"):
            st, _, _, _ = req("POST", "/releases", {"ecosystem": "wren", "package": "w", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201, f"expected valid wren version {v}")

        # Build metadata ignored -> 1.0.0 is same version as 1.0.0+build.01 -> already_released
        st, _, b, _ = req("POST", "/releases", {"ecosystem": "wren", "package": "w", "version": "1.0.0+other", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 409, "already_released")

        # Scan with different build metadata succeeds and preserves scan's text
        st, _, dep, _ = req(
            "POST",
            "/deployments/d1/scans",
            {"day": 0, "packages": [{"ecosystem": "wren", "package": "w", "version": "1.0.0+deployed.99"}]},
            token=self.SCANNER,
            idem_key=new_key(),
        )
        self.assertEqual(st, 200)
        self.assertEqual(dep["deployment"]["packages"][0]["version"], "1.0.0+deployed.99")

        # Range where introduced == fixed (via build metadata) -> 422
        st, _, b, _ = req(
            "POST",
            "/advisories",
            {
                "advisory_id": "W-EQ",
                "ecosystem": "wren",
                "package": "w",
                "ranges": [{"introduced": "1.0.0+a", "fixed": "1.0.0+b"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Verify stage-2 wren order:
        # "two numeric identifiers as numbers, two alphanumeric identifiers as strings,
        #  and a numeric identifier is newer than an alphanumeric one."
        # So 1.0.0-alpha < 1.0.0-1 (numeric 1 is NEWER than alphanumeric alpha!)
        # Range [1.0.0-alpha, 1.0.0-2): contains 1.0.0-alpha, 1.0.0-alpha.1, 1.0.0-1; excludes 1.0.0-2, 1.0.0-10, 1.0.0
        st, _, _, _ = req(
            "POST",
            "/advisories",
            {
                "advisory_id": "W-ORD",
                "ecosystem": "wren",
                "package": "w2",
                "ranges": [{"introduced": "1.0.0-alpha", "fixed": "1.0.0-2"}],
                "severity": 60,
                "likelihood": 100,
                "day": 0,
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 201)
        for v in ("1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0"):
            st, _, _, _ = req("POST", "/releases", {"ecosystem": "wren", "package": "w2", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)

        # Scan d1 at 1.0.0-1 -> MUST be exposed to W-ORD because 1.0.0-alpha < 1.0.0-1 < 1.0.0-2!
        st, _, _, _ = req("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": "wren", "package": "w2", "version": "1.0.0-1"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _, exps, _ = req("GET", "/exposures?deployment_id=d1", token=self.OPS)
        self.assertEqual([e["advisory_id"] for e in exps["exposures"]], ["W-ORD"])

        # Plan on day 0 picks oldest fix >= 1.0.0-2 -> 1.0.0-2
        st, _, pl, _ = req("POST", "/plans", {"day": 0, "slots": 1}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(pl["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "wren", "package": "w2", "version": "1.0.0-2"}])

    def test_heron_versions_and_equality(self) -> None:
        for bad in ("1.2.3.4.5.6", "01!1.0", "1.0!2", "1.0rc01", "1.0.alpha1", "1.0a1.post1", "1.0post1", "1.0dev0", "1.0rc", "1.0.01"):
            st, _, b, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "h", "version": bad, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assert_error(st, b, 422, "validation_failed")

        # Valid sequence: 2.0.dev1 < 2.0a1 < 2.0b2 < 2.0rc1 < 2.0 < 2.0.post1 < 1!0.1
        ordered = ["2.0.dev1", "2.0a1", "2.0b2", "2.0rc1", "2.0", "2.0.post1", "1!0.1"]
        for v in ordered:
            st, _, _, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "h", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201, f"failed heron release {v}")

        # 0!2.0.0.0 is same version as 2.0
        st, _, b, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "h", "version": "0!2.0.0.0", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 409, "already_released")

        # Range [2.0.dev1, 2.0.post1)
        st, _, _, _ = req(
            "POST",
            "/advisories",
            {
                "advisory_id": "H1",
                "ecosystem": "heron",
                "package": "h",
                "ranges": [{"introduced": "2.0.dev1", "fixed": "2.0.post1"}],
                "severity": 70,
                "likelihood": 100,
                "day": 0,
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 201)

        # Scan d1 with 0!2.0.0 (equivalent to 2.0, inside range)
        st, _, dep, _ = req("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": "heron", "package": "h", "version": "0!2.0.0"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        self.assertEqual(dep["deployment"]["packages"][0]["version"], "0!2.0.0")

        st, _, exps, _ = req("GET", "/exposures?deployment_id=d1", token=self.OPS)
        self.assertEqual(len(exps["exposures"]), 1)
        self.assertEqual(exps["exposures"][0]["version"], "0!2.0.0")

        # Yank 2.0.post1 using equivalent text 0!2.0.0.post1 -> response preserves "2.0.post1"
        st, _, yk, _ = req("POST", "/yanks", {"ecosystem": "heron", "package": "h", "version": "0!2.0.0.post1", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)
        self.assertEqual(yk["yank"]["version"], "2.0.post1")

        # Plan skips yanked 2.0.post1 and picks 1!0.1
        st, _, pl, _ = req("POST", "/plans", {"day": 0, "slots": 1}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(pl["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "heron", "package": "h", "version": "1!0.1"}])

    def test_crane_versions_and_equality(self) -> None:
        for bad in ("a1.0", ":1.0", "1.0-", "1.0-1-2", "1.0_2", "1.1234567890", "01:1.0"):
            st, _, b, _ = req("POST", "/releases", {"ecosystem": "crane", "package": "c", "version": bad, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assert_error(st, b, 422, "validation_failed")

        # Crane ordering:
        # 1.0~ < 1.0~rc1 < 1.0 < 1.0A < 1.0a < 1.0.1 < 1.0+dfsg < 1.0-1 < 1.2 < 1:0.1
        ordered = ["1.0~", "1.0~rc1", "1.0", "1.0A", "1.0a", "1.0.1", "1.0+dfsg", "1.0-1", "1.2", "1:0.1"]
        for v in ordered:
            st, _, _, _ = req("POST", "/releases", {"ecosystem": "crane", "package": "c", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201, f"failed crane release {v}")

        # Equivalence: 0:1.0-00 == 1.0, 1.02 == 1.2
        for eq_v in ("0:1.0-00", "1.02-0"):
            st, _, b, _ = req("POST", "/releases", {"ecosystem": "crane", "package": "c", "version": eq_v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assert_error(st, b, 409, "already_released")

        # Range [1.0~rc1, 1.0+dfsg)
        st, _, _, _ = req(
            "POST",
            "/advisories",
            {
                "advisory_id": "C1",
                "ecosystem": "crane",
                "package": "c",
                "ranges": [{"introduced": "1.0~rc1", "fixed": "1.0+dfsg"}],
                "severity": 50,
                "likelihood": 100,
                "day": 0,
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 201)

        # Scan d1 with 1.0~ (NOT exposed, since 1.0~ < 1.0~rc1)
        st, _, _, _ = req("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": "crane", "package": "c", "version": "1.0~"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _, exps, _ = req("GET", "/exposures?deployment_id=d1", token=self.OPS)
        self.assertEqual(exps["exposures"], [])

        # Scan d1 with 1.0.1 (inside range: letters < '.' < '+')
        st, _, _, _ = req("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": "crane", "package": "c", "version": "1.0.1"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _, exps, _ = req("GET", "/exposures?deployment_id=d1", token=self.OPS)
        self.assertEqual([e["advisory_id"] for e in exps["exposures"]], ["C1"])

        # Scan d1 with 1.0+dfsg -> closes C1
        st, _, _, _ = req("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": "crane", "package": "c", "version": "1.0+dfsg"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _, exps, _ = req("GET", "/exposures?deployment_id=d1", token=self.OPS)
        self.assertEqual(exps["exposures"], [])

    # ------------------------------------------------------------------
    # 4. Slot Grouping, Yanks, Freezes, Windows, Changes, Exposures & Risk
    # ------------------------------------------------------------------

    def test_slot_grouping_rules(self) -> None:
        # 4 deployments all in window on day 0
        self.reset_fleet(
            teams=[{"team_id": "t1", "token": self.T1}],
            deployments=[
                {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0]},
                {"deployment_id": "d4", "team_id": "t1", "criticality": 2, "windows": [0]},
            ],
        )
        # Release heron libz 1.0, 2.0 and plain libp 1.0.0, 2.0.0
        for eco, pkg, ver in [
            ("heron", "libz", "1.0"),
            ("heron", "libz", "2.0"),
            ("plain", "libp", "1.0.0"),
            ("plain", "libp", "2.0.0"),
        ]:
            st, _, _, _ = req("POST", "/releases", {"ecosystem": eco, "package": pkg, "version": ver, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)

        st, _, _, _ = req(
            "POST",
            "/advisories",
            {"advisory_id": "AH", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 500, "day": 0},
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 201)
        st, _, _, _ = req(
            "POST",
            "/advisories",
            {"advisory_id": "AP", "ecosystem": "plain", "package": "libp", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 80, "likelihood": 500, "day": 0},
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 201)

        # d1..d3 run heron libz 1.0; d1, d2 also run plain libp 1.0.0
        for did, pkgs in [
            ("d1", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"ecosystem": "plain", "package": "libp", "version": "1.0.0"}]),
            ("d2", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"ecosystem": "plain", "package": "libp", "version": "1.0.0"}]),
            ("d3", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]),
            ("d4", [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]),
        ]:
            st, _, _, _ = req("POST", f"/deployments/{did}/scans", {"day": 0, "packages": pkgs}, token=self.SCANNER, idem_key=new_key())
            self.assertEqual(st, 200)

        # Plan with slots=2: heron libz -> 2.0 on d1,d2,d3,d4 takes ONE slot! Plus 1 plain upgrade = 2 slots (5 upgrades total!).
        st, _, pl, _ = req("POST", "/plans", {"day": 0, "slots": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        ups = pl["plan"]["upgrades"]
        slots_used = len({
            (u["ecosystem"], u["package"], u["version"]) if u["ecosystem"] != "plain" else (u["deployment_id"], u["ecosystem"], u["package"], u["version"])
            for u in ups
        })
        self.assertEqual(slots_used, 2, f"expected 2 slots used, got {ups}")
        # Rule 4: must not stop early while plain or heron upgrades could fill the 2nd slot
        self.assertGreaterEqual(len(ups), 2)
        heron_ups = [u for u in ups if u["ecosystem"] == "heron"]
        plain_ups = [u for u in ups if u["ecosystem"] == "plain"]
        self.assertEqual(len(plain_ups), 1)
        self.assertEqual(len(heron_ups), 4, f"expected all 4 deployments grouped in 1 slot, got {heron_ups}")

    def test_yanks_and_freezes_and_changes_and_risk_arithmetic(self) -> None:
        # Release 1.0, 2.0 (to be yanked), 3.0
        for v in ("1.0", "2.0", "3.0"):
            st, _, _, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)

        st, _, _, _ = req(
            "POST",
            "/advisories",
            {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 90, "likelihood": 100, "day": 0},
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 201)

        # Scan d1 (crit 3) and d2 (crit 2, windows [1,4]) on day 1 with 1.0
        # Severity 90 -> fix_by = 1 + 7 = 8
        for did in ("d1", "d2"):
            st, _, _, _ = req("POST", f"/deployments/{did}/scans", {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, token=self.SCANNER, idem_key=new_key())
            self.assertEqual(st, 200)

        # Freeze validation checks
        st, _, b, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 0, "until": 2, "day": 1}, token=self.T1, idem_key=new_key())
        self.assert_error(st, b, 422, "validation_failed")  # from < day
        st, _, b, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 5, "until": 4, "day": 1}, token=self.T1, idem_key=new_key())
        self.assert_error(st, b, 422, "validation_failed")  # until < from

        # Freeze d1 from day 4 to day 6 (as team t1)
        st, _, fr, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 4, "until": 6, "day": 2}, token=self.T1, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(fr["freeze"], {"deployment_id": "d1", "from": 4, "until": 6, "day": 2})

        # Yank 2.0 on day 3
        st, _, yk, _ = req("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)
        self.assertEqual(yk["yank"], {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3})
        # Double yank -> 409 already_yanked
        st, _, b, _ = req("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 3}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 409, "already_yanked")

        # Scan d3 with yanked release 2.0 is ALLOWED
        st, _, _, _ = req("POST", "/deployments/d3/scans", {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)

        # Plan on day 4: d1 is frozen (4..6), d2 window includes 4, d3 not exposed.
        # Must NOT upgrade d1; MUST upgrade d2 to 3.0 (not yanked 2.0!)
        st, _, pl4, _ = req("POST", "/plans", {"day": 4, "slots": 10}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(pl4["plan"]["upgrades"], [{"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "3.0"}])

        # Change d1 criticality to 5 on day 5 (must not move fix_by=8)
        st, _, _, _ = req("POST", "/deployments/d1/changes", {"day": 5, "criticality": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 200)

        # Flag A1 exploited on day 9 (now d1 is > fix_by=8 -> overdue AND exploited!)
        st, _, _, _ = req("POST", "/advisories/A1/exploited", {"day": 9}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)

        # Summary on day 9:
        # d1: crit 5 * sev 90 * 10 (exploited) * 5 (overdue: 9 > 8) = 22500
        # d2: crit 2 * sev 90 * 10 * 5 = 9000 (not scanned as upgraded yet!)
        # total = 31500
        st, _, summ, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(summ, {"day": 9, "open_exposures": 2, "overdue": 2, "exploited_open": 2, "risk": 31500})

        # Unfrozen on day 7? Test day 7: after freeze ends (until=6), d1 CAN be planned on day 9
        st, _, pl9, _ = req("POST", "/plans", {"day": 9, "slots": 10}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        d1_ups = [u for u in pl9["plan"]["upgrades"] if u["deployment_id"] == "d1"]
        self.assertEqual(d1_ups, [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "3.0"}])

        # Reopening exposure check: close d1 by scanning 3.0 on day 10, then downgrade to 1.0 on day 11 -> new opened_day=11, fix_by=18
        st, _, _, _ = req("POST", "/deployments/d1/scans", {"day": 10, "packages": [{"ecosystem": "heron", "package": "libz", "version": "3.0"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _, _, _ = req("POST", "/deployments/d1/scans", {"day": 11, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _, exps, _ = req("GET", "/exposures?deployment_id=d1", token=self.T1)
        self.assertEqual(len(exps["exposures"]), 1)
        e = exps["exposures"][0]
        self.assertEqual(e["opened_day"], 11)
        self.assertEqual(e["fix_by"], 18)
        self.assertTrue(e["exploited"])
        self.assertFalse(e["overdue"])

    # ------------------------------------------------------------------
    # 5. Token Rotation & Key Persistence Across Rotation
    # ------------------------------------------------------------------

    def test_token_rotation_and_idempotency_across_rotation(self) -> None:
        k = new_key("rot")
        st, _, r1, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}, token=self.FEED, idem_key=k)
        self.assertEqual(st, 201)

        # Rotate feed token
        st, _, tok_resp, _ = req("POST", "/tokens", {"role": "feed", "token": "tok-feed-2", "day": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 200)
        self.assertEqual(tok_resp, {"token": {"role": "feed", "day": 2}})

        # Old token rejected; reusing old token for new rotation -> 409 token_taken
        st, _, b, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}, token=self.FEED, idem_key=new_key())
        self.assert_error(st, b, 401, "unauthenticated")

        st, _, b, _ = req("POST", "/tokens", {"role": "feed", "token": self.FEED, "day": 2}, token=self.OPS, idem_key=new_key())
        self.assert_error(st, b, 409, "token_taken")

        # Keys are scoped to caller, not token! Replay with new token returns original response
        st, _, r2, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}, token="tok-feed-2", idem_key=k)
        self.assertEqual(st, 201)
        self.assertEqual(r2, r1)

        # Rotate team token
        st, _, t_resp, _ = req("POST", "/tokens", {"team_id": "t1", "token": "tok-t1-new", "day": 3}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 200)
        self.assertEqual(t_resp, {"token": {"team_id": "t1", "day": 3}})
        st, _, b, _ = req("GET", "/deployments/d1", token=self.T1)
        self.assert_error(st, b, 401, "unauthenticated")
        st, _, _, _ = req("GET", "/deployments/d1", token="tok-t1-new")
        self.assertEqual(st, 200)

        # Invalid token bodies
        st, _, b, _ = req("POST", "/tokens", {"role": "ops", "token": "tok-ops-2", "day": 3}, token=self.OPS, idem_key=new_key())
        self.assert_error(st, b, 422, "validation_failed")
        st, _, b, _ = req("POST", "/tokens", {"role": "feed", "team_id": "t1", "token": "tok-bad", "day": 3}, token=self.OPS, idem_key=new_key())
        self.assert_error(st, b, 422, "validation_failed")

    # ------------------------------------------------------------------
    # 6. Exposures Pagination & Ordering
    # ------------------------------------------------------------------

    def test_exposures_pagination_and_ordering(self) -> None:
        st, _, _, _ = req("POST", "/releases", {"ecosystem": "wren", "package": "p1", "version": "1.0.0", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        for aid in ("A10", "A2", "A1"):
            st, _, _, _ = req(
                "POST",
                "/advisories",
                {"advisory_id": aid, "ecosystem": "wren", "package": "p1", "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 50, "likelihood": 100, "day": 0},
                token=self.FEED,
                idem_key=new_key(),
            )
            self.assertEqual(st, 201)
        for did in ("d2", "d1"):
            st, _, _, _ = req("POST", f"/deployments/{did}/scans", {"day": 0, "packages": [{"ecosystem": "wren", "package": "p1", "version": "1.0.0"}]}, token=self.SCANNER, idem_key=new_key())
            self.assertEqual(st, 200)

        # String order: d1/A1, d1/A10, d1/A2, d2/A1, d2/A10, d2/A2
        st, _, p1, _ = req("GET", "/exposures?limit=2", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertTrue(p1["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in p1["exposures"]], [("d1", "A1"), ("d1", "A10")])

        st, _, p2, _ = req("GET", "/exposures?limit=2&after=d1/A10", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertTrue(p2["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in p2["exposures"]], [("d1", "A2"), ("d2", "A1")])

        st, _, p3, _ = req("GET", "/exposures?limit=10&after=d2/A1", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertFalse(p3["has_more"])
        self.assertEqual([(e["deployment_id"], e["advisory_id"]) for e in p3["exposures"]], [("d2", "A10"), ("d2", "A2")])

        # Bad query params
        for q in ("limit=0", "limit=501", "after=bad", "after=a/b/c", "after=/a", "after=a/"):
            st, _, b, _ = req("GET", f"/exposures?{q}", token=self.OPS)
            self.assert_error(st, b, 422, "validation_failed")

    # ------------------------------------------------------------------
    # 7. State Export / Import & Invalid Import Rejection
    # ------------------------------------------------------------------

    def test_export_import_roundtrip_and_invalid_import(self) -> None:
        k_rel = new_key("exp-rel")
        req("POST", "/releases", {"ecosystem": "crane", "package": "libx", "version": "1.0-1", "day": 2}, token=self.FEED, idem_key=k_rel)
        req("POST", "/releases", {"ecosystem": "crane", "package": "libx", "version": "1.0-2", "day": 2}, token=self.FEED, idem_key=new_key())
        req("POST", "/advisories", {"advisory_id": "AX", "ecosystem": "crane", "package": "libx", "ranges": [{"introduced": "1.0-1", "fixed": "1.0-2"}], "severity": 80, "likelihood": 100, "day": 2}, token=self.FEED, idem_key=new_key())
        req("POST", "/deployments/d1/scans", {"day": 2, "packages": [{"ecosystem": "crane", "package": "libx", "version": "1.0-1"}]}, token=self.SCANNER, idem_key=new_key())
        req("POST", "/freezes", {"deployment_id": "d1", "from": 5, "until": 7, "day": 2}, token=self.T1, idem_key=new_key())
        req("POST", "/yanks", {"ecosystem": "crane", "package": "libx", "version": "1.0-2", "day": 3}, token=self.FEED, idem_key=new_key())

        st, _, exported, _ = req("GET", "/_test/export")
        self.assertEqual(st, 200)

        # Invalid import leaves state untouched
        for bad_doc in ({}, {"bad": "doc"}, "not-an-object", []):
            st, _, b, _ = req("POST", "/_test/import", bad_doc)
            self.assert_error(st, b, 422, "validation_failed")
        st, _, summ_before, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(summ_before["day"], 3)

        # Reset then restore
        self.reset_fleet()
        st, _, summ_empty, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(summ_empty["open_exposures"], 0)

        st, _, _, _ = req("POST", "/_test/import", exported)
        self.assertEqual(st, 204)

        # Verify restored summary, freeze, yank, idempotency key
        st, _, summ_after, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(summ_after, summ_before)

        # Freeze still active on day 5
        st, _, pl5, _ = req("POST", "/plans", {"day": 5, "slots": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(pl5["plan"]["upgrades"], [])

        # Replay pre-export key on stale day 2
        st, _, rep, _ = req("POST", "/releases", {"ecosystem": "crane", "package": "libx", "version": "1.0-1", "day": 2}, token=self.FEED, idem_key=k_rel)
        self.assertEqual(st, 201)
        self.assertEqual(rep["release"]["version"], "1.0-1")

    # ------------------------------------------------------------------
    # 8. Concurrency & Concurrent Idempotency
    # ------------------------------------------------------------------

    def test_concurrent_same_idempotency_key_and_reads(self) -> None:
        st, _, _, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "p", "version": "1.0", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        st, _, _, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "p", "version": "2.0", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        st, _, _, _ = req("POST", "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "p", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 100, "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        st, _, _, _ = req("POST", "/deployments/d1/scans", {"day": 0, "packages": [{"ecosystem": "heron", "package": "p", "version": "1.0"}]}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)

        shared_key = new_key("concurrent-plan")
        def call_plan(_i: int) -> tuple[int, object]:
            s, _, b, _ = req("POST", "/plans", {"day": 0, "slots": 1}, token=self.OPS, idem_key=shared_key)
            return s, b

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(call_plan, range(16)))

        for s, b in results:
            self.assertEqual(s, 201, f"concurrent idempotent plan failed: {s} {b}")
            self.assertEqual(b, results[0][1])

        # 50 concurrent summary/exposures requests
        def call_read(i: int) -> tuple[int, object]:
            path = "/summary" if i % 2 == 0 else "/exposures"
            s, _, b, _ = req("GET", path, token=self.OPS)
            return s, b

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            reads = list(pool.map(call_read, range(50)))
        for s, b in reads:
            self.assertEqual(s, 200, f"concurrent read failed: {s} {b}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
