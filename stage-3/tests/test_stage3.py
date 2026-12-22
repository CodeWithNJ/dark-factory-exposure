"""Black-box HTTP acceptance tests for Exposure Stage 3.

Written strictly from stage-1.md, stage-2.md, and stage-3.md specifications
without reading any Stage 3 implementation code. Exercises only the running
service's external HTTP endpoints.

Run:
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest stage-3/tests/test_stage3.py -v
"""

from __future__ import annotations

import concurrent.futures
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
            return resp.status, resp_headers, _try_json(raw), raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        resp_headers = {k.lower(): v for k, v in exc.headers.items()}
        return exc.code, resp_headers, _try_json(raw), raw


def _try_json(raw: bytes) -> object:
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return raw.decode("utf-8", errors="replace")


def new_key(prefix: str = "k") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


class ExposureStage3BlackBoxTest(unittest.TestCase):
    FEED = "tok-feed-s3"
    SCANNER = "tok-scanner-s3"
    OPS = "tok-ops-s3"
    T1 = "tok-team-1-s3"
    T2 = "tok-team-2-s3"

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
                {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d3", "team_id": "t2", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ]
        st, _, _, _ = req(
            "POST",
            "/_test/reset",
            {
                "teams": teams,
                "deployments": deployments,
                "feed_token": self.FEED,
                "scanner_token": self.SCANNER,
                "ops_token": self.OPS,
            },
            timeout=10.0,
        )
        self.assertEqual(st, 204)

    def assert_error(self, status: int, body: object, expected_status: int, expected_code: str) -> None:
        self.assertEqual(status, expected_status, f"Expected HTTP {expected_status} ({expected_code}), got {status}: {body}")
        self.assertIsInstance(body, dict)
        assert isinstance(body, dict)
        self.assertIn("error", body)
        self.assertEqual(body["error"].get("code"), expected_code, f"Unexpected error body: {body}")
        self.assertIsInstance(body["error"].get("message"), str)

    def release(
        self,
        pkg: str,
        ver: str,
        day: int = 0,
        eco: str | None = None,
        requires: list[dict] | None = None,
    ) -> dict:
        payload: dict = {"package": pkg, "version": ver, "day": day}
        if eco is not None:
            payload["ecosystem"] = eco
        if requires is not None:
            payload["requires"] = requires
        st, _, body, _ = req("POST", "/releases", payload, token=self.FEED, idem_key=new_key("rel"))
        self.assertEqual(st, 201, f"release failed: {st} {body}")
        assert isinstance(body, dict)
        return body["release"]

    def advisory(
        self,
        aid: str,
        pkg: str,
        ranges: list[dict],
        sev: int = 75,
        lik: int = 100,
        day: int = 0,
        eco: str | None = None,
    ) -> dict:
        payload: dict = {
            "advisory_id": aid,
            "package": pkg,
            "ranges": ranges,
            "severity": sev,
            "likelihood": lik,
            "day": day,
        }
        if eco is not None:
            payload["ecosystem"] = eco
        st, _, body, _ = req("POST", "/advisories", payload, token=self.FEED, idem_key=new_key("adv"))
        self.assertEqual(st, 201, f"advisory failed: {st} {body}")
        assert isinstance(body, dict)
        return body["advisory"]

    def scan(self, did: str, day: int, packages: list[dict]) -> dict:
        st, _, body, _ = req(
            "POST",
            f"/deployments/{did}/scans",
            {"day": day, "packages": packages},
            token=self.SCANNER,
            idem_key=new_key("scn"),
        )
        self.assertEqual(st, 200, f"scan failed: {st} {body}")
        assert isinstance(body, dict)
        return body["deployment"]

    # ------------------------------------------------------------------
    # 1. Requirements on POST /releases
    # ------------------------------------------------------------------

    def test_release_requires_schema_and_validation(self) -> None:
        # Without requires -> response always shows requires: []
        rel0 = self.release("libz", "1.0.0", day=0)
        self.assertEqual(
            rel0,
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []},
        )

        # Explicit empty list -> requires: []
        rel1 = self.release("liba", "1.0.0", day=0, eco="wren", requires=[])
        self.assertEqual(rel1["requires"], [])

        # Forward reference to unreleased packages up to 10 requirements allowed
        reqs_10 = [
            {"package": f"dep-{i}", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}
            for i in range(10)
        ]
        rel10 = self.release("app", "1.0.0", day=0, eco="wren", requires=reqs_10)
        self.assertEqual(len(rel10["requires"]), 10)
        self.assertEqual(rel10["requires"], reqs_10)

        # Null introduced/fixed bounds in range allowed
        rel_nulls = self.release(
            "app-any",
            "1.0",
            day=0,
            eco="heron",
            requires=[{"package": "libz", "range": {"introduced": None, "fixed": None}}],
        )
        self.assertEqual(rel_nulls["requires"][0]["range"], {"introduced": None, "fixed": None})

        # 11 requirements -> 422
        reqs_11 = [
            {"package": f"dep-{i}", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}
            for i in range(11)
        ]
        st, _, b, _ = req(
            "POST",
            "/releases",
            {"ecosystem": "wren", "package": "app", "version": "2.0.0", "day": 0, "requires": reqs_11},
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Self-requirement -> 422
        st, _, b, _ = req(
            "POST",
            "/releases",
            {
                "ecosystem": "plain",
                "package": "selfpkg",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "selfpkg", "range": {"introduced": "0.1.0", "fixed": None}}],
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Duplicate required package -> 422
        st, _, b, _ = req(
            "POST",
            "/releases",
            {
                "ecosystem": "plain",
                "package": "duppkg",
                "version": "1.0.0",
                "day": 0,
                "requires": [
                    {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.5.0"}},
                    {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}},
                ],
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Bad types and unknown fields inside requires/range -> 422
        bad_payloads = [
            {"package": "bad1", "version": "1.0.0", "day": 0, "requires": None},
            {"package": "bad2", "version": "1.0.0", "day": 0, "requires": "libz"},
            {"package": "bad3", "version": "1.0.0", "day": 0, "requires": [{}]},
            {
                "package": "bad4",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}, "ecosystem": "plain"}],
            },
            {
                "package": "bad5",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0", "extra": 1}}],
            },
            {
                "package": "bad6",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "BadPkgName", "range": {"introduced": None, "fixed": None}}],
            },
            {
                "ecosystem": "plain",
                "package": "bad7",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0-rc.1", "fixed": None}}],
            },
            {
                "ecosystem": "wren",
                "package": "bad8",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.2.0+a", "fixed": "1.2.0+b"}}],
            },
            {
                "ecosystem": "heron",
                "package": "bad9",
                "version": "1.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "2.0", "fixed": "1.9"}}],
            },
            {
                "ecosystem": "crane",
                "package": "bad10",
                "version": "1.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0", "fixed": "1.0~rc1"}}],
            },
            {
                "ecosystem": "wren",
                "package": "bad11",
                "version": "1.0.0",
                "day": 0,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0-" + "a" * 60, "fixed": None}}],
            },
        ]
        for payload in bad_payloads:
            st, _, b, _ = req("POST", "/releases", payload, token=self.FEED, idem_key=new_key())
            self.assert_error(st, b, 422, "validation_failed")

    def test_release_requires_error_precedence(self) -> None:
        self.release("libz", "1.0.0", day=5)
        # Invalid requires body on stale day=1 -> body validation (422) before stale_time (409)
        st, _, b, _ = req(
            "POST",
            "/releases",
            {
                "package": "libz",
                "version": "1.0.0",
                "day": 1,
                "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}}],
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 422, "validation_failed")

        # Valid requires on stale day=1 for already released version -> stale_time (409) before already_released
        st, _, b, _ = req(
            "POST",
            "/releases",
            {
                "package": "libz",
                "version": "1.0.0",
                "day": 1,
                "requires": [{"package": "other", "range": {"introduced": None, "fixed": None}}],
            },
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assert_error(st, b, 409, "stale_time")

    # ------------------------------------------------------------------
    # 2. Top-level packages and exposure `via`
    # ------------------------------------------------------------------

    def test_via_graph_chains_diamonds_cycles_and_ecosystems(self) -> None:
        # Graph in wren:
        #   worker -> mid -> libz
        #   api    -> mid -> libz
        #   cli    -> libz
        #   libz is exposed; worker is also exposed (self top-level);
        #   missing-caller -> ghost (not installed) -> libz (installed, NOT via missing-caller);
        #   broken-caller requires libz >= 2.0.0 (not holding since libz=1.0.0, STILL requires libz -> broken-caller in via!)
        self.release("libz", "1.0.0", day=0, eco="wren")
        self.release("mid", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}])
        self.release("api", "1.0.0", day=0, eco="wren", requires=[{"package": "mid", "range": {"introduced": "1.0.0", "fixed": None}}])
        self.release("worker", "1.0.0", day=0, eco="wren", requires=[{"package": "mid", "range": {"introduced": "1.0.0", "fixed": None}}])
        self.release("cli", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": None, "fixed": None}}])
        self.release("broken-caller", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": "2.0.0", "fixed": None}}])
        self.release("ghost", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": None, "fixed": None}}])
        self.release("not-via-ghost", "1.0.0", day=0, eco="wren", requires=[{"package": "ghost", "range": {"introduced": None, "fixed": None}}])

        # Also in crane: libz 1.0 (different ecosystem, NOT required by wren packages!)
        self.release("libz", "1.0", day=0, eco="crane")

        # Cycle in heron: cyc-a <-> cyc-b, plus cyc-entry -> cyc-a (on d2 only)
        self.release("cyc-a", "1.0", day=0, eco="heron", requires=[{"package": "cyc-b", "range": {"introduced": None, "fixed": None}}])
        self.release("cyc-b", "1.0", day=0, eco="heron", requires=[{"package": "cyc-a", "range": {"introduced": None, "fixed": None}}])
        self.release("cyc-entry", "1.0", day=0, eco="heron", requires=[{"package": "cyc-a", "range": {"introduced": None, "fixed": None}}])

        self.advisory("A-WLIBZ", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=80, day=1, eco="wren")
        self.advisory("A-WWORK", "worker", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=60, day=1, eco="wren")
        self.advisory("A-CLIBZ", "libz", [{"introduced": "1.0", "fixed": "2.0"}], sev=50, day=1, eco="crane")
        self.advisory("A-CYCA", "cyc-a", [{"introduced": "1.0", "fixed": "2.0"}], sev=70, day=1, eco="heron")

        # d1 runs wren graph + crane libz + pure cycle cyc-a/cyc-b (without cyc-entry or ghost)
        self.scan("d1", 1, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0+build9"},
            {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "cli", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "broken-caller", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "not-via-ghost", "version": "1.0.0"},
            {"ecosystem": "crane", "package": "libz", "version": "0:1.0-0"},
            {"ecosystem": "heron", "package": "cyc-a", "version": "0!1.0.0"},
            {"ecosystem": "heron", "package": "cyc-b", "version": "1.0"},
        ])

        # d2 runs cyc-entry -> cyc-a <-> cyc-b
        self.scan("d2", 1, [
            {"ecosystem": "heron", "package": "cyc-entry", "version": "1.0"},
            {"ecosystem": "heron", "package": "cyc-a", "version": "1.0"},
            {"ecosystem": "heron", "package": "cyc-b", "version": "1.0"},
        ])

        st, _, res_ops, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(st, 200)
        by_key = {(e["deployment_id"], e["advisory_id"]): e for e in res_ops["exposures"]}

        self.assertEqual(by_key[("d1", "A-WLIBZ")]["via"], ["api", "broken-caller", "cli", "worker"])
        self.assertEqual(by_key[("d1", "A-WWORK")]["via"], ["worker"])
        self.assertEqual(by_key[("d1", "A-CLIBZ")]["via"], ["libz"])
        self.assertEqual(by_key[("d1", "A-CYCA")]["via"], [])
        self.assertEqual(by_key[("d2", "A-CYCA")]["via"], ["cyc-entry"])

        # Team token sees same via on own deployments
        st, _, res_t1, _ = req("GET", "/exposures?deployment_id=d1", token=self.T1)
        self.assertEqual(st, 200)
        t1_by_key = {e["advisory_id"]: e for e in res_t1["exposures"]}
        self.assertEqual(t1_by_key["A-WLIBZ"]["via"], ["api", "broken-caller", "cli", "worker"])

        # Scan d1 again on day 3 removing api and broken-caller, keeping mid and libz -> via updates, opened_day stays 1
        self.scan("d1", 3, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
        ])
        st, _, res2, _ = req("GET", "/exposures?deployment_id=d1", token=self.OPS)
        self.assertEqual(st, 200)
        by_id = {e["advisory_id"]: e for e in res2["exposures"]}
        self.assertEqual(by_id["A-WLIBZ"]["via"], ["worker"])
        self.assertEqual(by_id["A-WLIBZ"]["opened_day"], 1)

    # ------------------------------------------------------------------
    # 3. Plans with Requirements (Rules 3 and 4)
    # ------------------------------------------------------------------

    def test_plan_spec_example_coordinated_upgrade_and_slots(self) -> None:
        # Exact example from stage-3.md "Plans":
        # libz, api, worker at 1.0.0.
        # api 1.0.0 & worker 1.0.0 require libz < 1.1.0.
        # Advisory covers libz < 1.1.0.
        # api 2.0.0 requires libz >= 1.1.0.
        # worker 2.0.0 requires libz in [1.1.0, 2.0.0).
        # libz 1.1.0 and 2.0.0 both released.
        self.release("libz", "1.0.0", day=0)
        self.release("libz", "1.1.0", day=0)
        self.release("libz", "2.0.0", day=0)
        self.release("api", "1.0.0", day=0, requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
        self.release("worker", "1.0.0", day=0, requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
        self.release("api", "2.0.0", day=0, requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])
        self.release("worker", "2.0.0", day=0, requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}])

        self.advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}], sev=90, day=1)

        # Scan only d1
        self.scan("d1", 1, [
            {"package": "libz", "version": "1.0.0"},
            {"package": "api", "version": "1.0.0"},
            {"package": "worker", "version": "1.0.0"},
        ])

        # With slots=2 on day 1, no 2-slot set satisfies rule 3 and closes A1 -> 0 upgrades
        st, _, pl1, _ = req("POST", "/plans", {"day": 1, "slots": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(pl1["plan"]["upgrades"], [])

        # With slots=3 on day 2, rule 4 forces closing A1 using api->2.0.0, worker->2.0.0, libz->1.1.0 (NOT libz->2.0.0!)
        st, _, pl2, _ = req("POST", "/plans", {"day": 2, "slots": 3}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        ups = {(u["package"], u["version"]) for u in pl2["plan"]["upgrades"]}
        self.assertEqual(
            ups,
            {("api", "2.0.0"), ("worker", "2.0.0"), ("libz", "1.1.0")},
            f"Unexpected plan upgrades: {pl2['plan']['upgrades']}",
        )

    def test_plan_rules_upgraded_package_reqs_and_unrelated_broken_reqs(self) -> None:
        # 1) app 1.0 (exposed) -> app 2.0 requires missing-pkg (not run by d1) -> cannot upgrade app to 2.0
        # 2) app 3.0 requires dep >= 2.0 (dep 1.0 is run by d1, dep 2.0 released) -> can upgrade {app->3.0, dep->2.0}
        # 3) Pre-existing broken req between unrelated un-upgraded packages x->y must NOT block upgrading z!
        self.release("app", "1.0", day=0, eco="heron")
        self.release("app", "2.0", day=0, eco="heron", requires=[{"package": "missing-pkg", "range": {"introduced": None, "fixed": None}}])
        self.release("app", "3.0", day=0, eco="heron", requires=[{"package": "dep", "range": {"introduced": "2.0", "fixed": None}}])
        self.release("dep", "1.0", day=0, eco="heron")
        self.release("dep", "2.0", day=0, eco="heron")
        self.release("missing-pkg", "1.0", day=0, eco="heron")
        self.release("x", "1.0", day=0, eco="heron", requires=[{"package": "y", "range": {"introduced": "9.0", "fixed": None}}])
        self.release("y", "1.0", day=0, eco="heron")
        self.release("z", "1.0", day=0, eco="heron")
        self.release("z", "2.0", day=0, eco="heron")

        self.advisory("A-APP", "app", [{"introduced": "1.0", "fixed": "2.0"}], sev=80, day=1, eco="heron")
        self.advisory("A-Z", "z", [{"introduced": "1.0", "fixed": "2.0"}], sev=95, day=1, eco="heron")

        self.scan("d1", 1, [
            {"ecosystem": "heron", "package": "app", "version": "1.0"},
            {"ecosystem": "heron", "package": "dep", "version": "1.0"},
            {"ecosystem": "heron", "package": "x", "version": "1.0"},
            {"ecosystem": "heron", "package": "y", "version": "1.0"},
            {"ecosystem": "heron", "package": "z", "version": "1.0"},
        ])

        # With slots=1: can't upgrade app+dep (needs 2 slots), CAN upgrade z->2.0 despite broken x->y!
        st, _, pl1, _ = req("POST", "/plans", {"day": 1, "slots": 1}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(
            pl1["plan"]["upgrades"],
            [{"deployment_id": "d1", "ecosystem": "heron", "package": "z", "version": "2.0"}],
        )

        # Apply z->2.0 via scan on day 1
        self.scan("d1", 1, [
            {"ecosystem": "heron", "package": "app", "version": "1.0"},
            {"ecosystem": "heron", "package": "dep", "version": "1.0"},
            {"ecosystem": "heron", "package": "x", "version": "1.0"},
            {"ecosystem": "heron", "package": "y", "version": "1.0"},
            {"ecosystem": "heron", "package": "z", "version": "2.0"},
        ])

        # With slots=2 on day 2: must skip app 2.0 (missing-pkg not on d1) and pick {app->3.0, dep->2.0}
        st, _, pl2, _ = req("POST", "/plans", {"day": 2, "slots": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        ups2 = {(u["package"], u["version"]) for u in pl2["plan"]["upgrades"]}
        self.assertEqual(ups2, {("app", "3.0"), ("dep", "2.0")})

    def test_plan_yanked_dependency_target_blocked(self) -> None:
        # d1 runs app 1.0 (requires libz < 2.0) and libz 1.0 (exposed).
        # libz 2.0 and 3.0 released; app 2.0 requires libz in [2.0, 3.0); app 3.0 requires libz >= 3.0.
        # Yank libz 2.0 -> {app->2.0, libz->2.0} is illegal; must use {app->3.0, libz->3.0}!
        self.release("libz", "1.0.0", day=0, eco="wren")
        self.release("libz", "2.0.0", day=0, eco="wren")
        self.release("libz", "3.0.0", day=0, eco="wren")
        self.release("app", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": None, "fixed": "2.0.0"}}])
        self.release("app", "2.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}])
        self.release("app", "3.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": "3.0.0", "fixed": None}}])
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=80, day=1, eco="wren")
        self.scan("d1", 1, [
            {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ])
        st, _, _ = req("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1}, token=self.FEED, idem_key=new_key())[:3]
        self.assertEqual(st, 200)

        st, _, pl, _ = req("POST", "/plans", {"day": 1, "slots": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        ups = {(u["package"], u["version"]) for u in pl["plan"]["upgrades"]}
        self.assertEqual(ups, {("app", "3.0.0"), ("libz", "3.0.0")})

    def test_plan_shared_slot_with_dependencies(self) -> None:
        # Both d1 and d2 run wren api 1.0.0 (req libz < 1.1.0) and wren libz 1.0.0 (exposed).
        # Because wren shares slots for same (eco, pkg, target_ver), slots=2 suffices for BOTH d1 and d2!
        self.release("libz", "1.0.0", day=0, eco="wren")
        self.release("libz", "1.1.0", day=0, eco="wren")
        self.release("api", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
        self.release("api", "2.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], sev=80, day=1, eco="wren")
        for did in ("d1", "d2"):
            self.scan(did, 1, [
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ])

        st, _, pl, _ = req("POST", "/plans", {"day": 1, "slots": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        ups = {(u["deployment_id"], u["package"], u["version"]) for u in pl["plan"]["upgrades"]}
        self.assertEqual(
            ups,
            {
                ("d1", "api", "2.0.0"),
                ("d1", "libz", "1.1.0"),
                ("d2", "api", "2.0.0"),
                ("d2", "libz", "1.1.0"),
            },
        )

    # ------------------------------------------------------------------
    # 4. Reading the past (as_of)
    # ------------------------------------------------------------------

    def test_as_of_validation_and_error_precedence(self) -> None:
        # At day 0 right after reset: as_of=0 is valid; as_of=1 is 422
        for ep in ("/exposures?as_of=0", "/summary?as_of=0", "/deployments/d1?as_of=0"):
            st, _, _, _ = req("GET", ep, token=self.OPS)
            self.assertEqual(st, 200, f"{ep} failed at day 0")

        for bad in ("1", "-1", "abc", "1.5", "", "true"):
            q = urllib.parse.quote(bad)
            for ep in (f"/exposures?as_of={q}", f"/summary?as_of={q}", f"/deployments/d1?as_of={q}"):
                st, _, b, _ = req("GET", ep, token=self.OPS)
                self.assert_error(st, b, 422, "validation_failed")

        # Advance day to 5
        self.release("libz", "1.0.0", day=5)

        # Auth & role precede as_of validation
        st, _, b, _ = req("GET", "/summary?as_of=bad", token="nope")
        self.assert_error(st, b, 401, "unauthenticated")
        st, _, b, _ = req("GET", "/summary?as_of=bad", token=self.T1)
        self.assert_error(st, b, 403, "forbidden")
        st, _, b, _ = req("GET", "/exposures?as_of=bad", token=self.FEED)
        self.assert_error(st, b, 403, "forbidden")

        # Path id (404) precedes as_of validation on /deployments/{id}
        st, _, b, _ = req("GET", "/deployments/no-such?as_of=999", token=self.OPS)
        self.assert_error(st, b, 404, "not_found")
        st, _, b, _ = req("GET", "/deployments/d3?as_of=-1", token=self.T1)  # d3 belongs to t2
        self.assert_error(st, b, 404, "not_found")

        # /exposures: limit and after checked before as_of (both 422, verify accepted vs rejected combos)
        st, _, b, _ = req("GET", "/exposures?limit=0&as_of=999", token=self.OPS)
        self.assert_error(st, b, 422, "validation_failed")
        st, _, b, _ = req("GET", "/exposures?after=bad&as_of=999", token=self.OPS)
        self.assert_error(st, b, 422, "validation_failed")

    def test_as_of_timeline_exposures_summary_deployments_and_filters(self) -> None:
        # Day 0: releases
        self.release("libz", "1.0.0", day=0, eco="wren")
        self.release("libz", "1.1.0", day=0, eco="wren")
        self.release("libz", "2.0.0", day=0, eco="wren")
        self.release("api", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": None, "fixed": None}}])
        self.release("worker", "1.0.0", day=0, eco="wren", requires=[{"package": "libz", "range": {"introduced": None, "fixed": None}}])
        self.release("other", "1.0.0", day=0, eco="heron")

        # Day 2: scan d1 ([api, libz 1.0.0]) and d3 ([other 1.0.0]); advisory A1 (sev=90 => fix_by=2+7=9) and A2 (heron, sev=50 => fix_by=92)
        self.scan("d1", 2, [
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ])
        self.scan("d3", 2, [{"ecosystem": "heron", "package": "other", "version": "1.0.0"}])
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=90, day=2, eco="wren")
        self.advisory("A2", "other", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=50, day=2, eco="heron")

        # Day 4: change d1 criticality 3 -> 5, windows -> [1, 4]
        st, _, _, _ = req(
            "POST",
            "/deployments/d1/changes",
            {"day": 4, "criticality": 5, "windows": [1, 4]},
            token=self.OPS,
            idem_key=new_key(),
        )
        self.assertEqual(st, 200)

        # Day 6: two scans on d1 on the same day! First replaces api with cli? No, replaces api with worker and updates libz to 1.1.0 (still exposed)
        self.scan("d1", 6, [{"ecosystem": "wren", "package": "libz", "version": "1.1.0"}])
        self.scan("d1", 6, [
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0"},
        ])

        # Day 7: flag A1 exploited
        st, _, _, _ = req("POST", "/advisories/A1/exploited", {"day": 7}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)

        # Day 10: A1 is overdue (10 > 9) and exploited (7 <= 10)
        # Advance to day 12: close A1 on d1
        self.scan("d1", 12, [
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
        ])

        # Day 15: reopen A1 on d1 with libz 1.0.0 alone (opened_day=15, fix_by=22, via=["libz"])
        self.scan("d1", 15, [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])

        # Verify historical snapshots at as_of = 1, 2, 4, 6, 7, 9, 10, 12, 15
        # Day 1: no scans yet
        st, _, d1_1, _ = req("GET", "/deployments/d1?as_of=1", token=self.T1)
        self.assertEqual(st, 200)
        self.assertEqual(d1_1["deployment"]["criticality"], 3)
        self.assertEqual(d1_1["deployment"]["windows"], [0, 1, 2, 3, 4, 5, 6])
        self.assertEqual(d1_1["deployment"]["packages"], [])
        self.assertIsNone(d1_1["deployment"]["last_scan_day"])
        st, _, s_1, _ = req("GET", "/summary?as_of=1", token=self.OPS)
        self.assertEqual(s_1, {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

        # Day 2: d1 has crit=3, A1 open (3*90=270), d3 has crit=4, A2 open (4*50=200) => risk=470
        st, _, d1_2, _ = req("GET", "/deployments/d1?as_of=2", token=self.OPS)
        self.assertEqual(d1_2["deployment"]["last_scan_day"], 2)
        self.assertEqual(
            d1_2["deployment"]["packages"],
            [
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        )
        st, _, e_2, _ = req("GET", "/exposures?as_of=2&deployment_id=d1", token=self.T1)
        self.assertEqual(len(e_2["exposures"]), 1)
        self.assertEqual(e_2["exposures"][0]["via"], ["api"])
        self.assertEqual(e_2["exposures"][0]["version"], "1.0.0")
        self.assertFalse(e_2["exposures"][0]["exploited"])
        self.assertFalse(e_2["exposures"][0]["overdue"])
        st, _, s_2, _ = req("GET", "/summary?as_of=2", token=self.OPS)
        self.assertEqual(s_2, {"day": 2, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 470})

        # Day 4: d1 crit=5, windows=[1,4] -> A1 weight=5*90=450, A2=200 => risk=650
        st, _, d1_4, _ = req("GET", "/deployments/d1?as_of=4", token=self.OPS)
        self.assertEqual(d1_4["deployment"]["criticality"], 5)
        self.assertEqual(d1_4["deployment"]["windows"], [1, 4])
        st, _, s_4, _ = req("GET", "/summary?as_of=4", token=self.OPS)
        self.assertEqual(s_4, {"day": 4, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 650})

        # Day 6: latest scan on day 6 has worker + libz 1.1.0 -> via=["worker"], opened_day=2
        st, _, e_6, _ = req("GET", "/exposures?as_of=6&ecosystem=wren", token=self.OPS)
        self.assertEqual(len(e_6["exposures"]), 1)
        self.assertEqual(e_6["exposures"][0]["version"], "1.1.0")
        self.assertEqual(e_6["exposures"][0]["via"], ["worker"])
        self.assertEqual(e_6["exposures"][0]["opened_day"], 2)
        self.assertFalse(e_6["exposures"][0]["exploited"])

        # Day 7: A1 exploited -> 5*90*10 = 4500 + 200 = 4700
        st, _, s_7, _ = req("GET", "/summary?as_of=7", token=self.OPS)
        self.assertEqual(s_7, {"day": 7, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 4700})

        # Day 9: fix_by=9 -> NOT overdue yet!
        st, _, s_9, _ = req("GET", "/summary?as_of=9", token=self.OPS)
        self.assertEqual(s_9, {"day": 9, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 4700})

        # Day 10: overdue! -> 5*90*10*5 = 22500 + 200 = 22700
        st, _, e_10, _ = req("GET", "/exposures?as_of=10&deployment_id=d1", token=self.OPS)
        self.assertTrue(e_10["exposures"][0]["exploited"])
        self.assertTrue(e_10["exposures"][0]["overdue"])
        st, _, s_10, _ = req("GET", "/summary?as_of=10", token=self.OPS)
        self.assertEqual(s_10, {"day": 10, "open_exposures": 2, "overdue": 1, "exploited_open": 1, "risk": 22700})

        # Day 12: A1 closed on d1, only d3/A2 remains (risk=200)
        st, _, e_12, _ = req("GET", "/exposures?as_of=12&deployment_id=d1", token=self.OPS)
        self.assertEqual(e_12["exposures"], [])
        st, _, s_12, _ = req("GET", "/summary?as_of=12", token=self.OPS)
        self.assertEqual(s_12, {"day": 12, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 200})

        # Pagination + filter with as_of=10 (2 exposures: d1/A1, d3/A2)
        st, _, p1, _ = req("GET", "/exposures?as_of=10&limit=1", token=self.OPS)
        self.assertTrue(p1["has_more"])
        self.assertEqual(p1["exposures"][0]["deployment_id"], "d1")
        st, _, p2, _ = req("GET", "/exposures?as_of=10&limit=1&after=d1/A1", token=self.OPS)
        self.assertFalse(p2["has_more"])
        self.assertEqual(p2["exposures"][0]["deployment_id"], "d3")

        # Day 15: A1 reopened with opened_day=15, fix_by=22, via=["libz"], exploited=true, overdue=false -> 4500 + 200 = 4700
        st, _, e_15, _ = req("GET", "/exposures?as_of=15&deployment_id=d1", token=self.OPS)
        self.assertEqual(e_15["exposures"][0]["opened_day"], 15)
        self.assertEqual(e_15["exposures"][0]["fix_by"], 22)
        self.assertEqual(e_15["exposures"][0]["via"], ["libz"])
        self.assertTrue(e_15["exposures"][0]["exploited"])
        self.assertFalse(e_15["exposures"][0]["overdue"])
        st, _, s_15, _ = req("GET", "/summary?as_of=15", token=self.OPS)
        self.assertEqual(s_15, {"day": 15, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 4700})

    # ------------------------------------------------------------------
    # 5. Stage 3 <-> Stage 3 Export / Import & Concurrency
    # ------------------------------------------------------------------

    def test_stage3_export_import_preserves_history_requires_and_retries(self) -> None:
        self.release("libz", "1.0.0", day=0, eco="wren")
        self.release("libz", "2.0.0", day=0, eco="wren")
        k_rel = new_key("rel")
        st, _, r_api, _ = req(
            "POST",
            "/releases",
            {
                "ecosystem": "wren",
                "package": "api",
                "version": "1.0.0",
                "day": 1,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
            },
            token=self.FEED,
            idem_key=k_rel,
        )
        self.assertEqual(st, 201)
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=80, day=2, eco="wren")
        self.scan("d1", 2, [
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        ])
        self.scan("d1", 5, [{"ecosystem": "wren", "package": "libz", "version": "2.0.0"}])

        st, _, exported, _ = req("GET", "/_test/export")
        self.assertEqual(st, 200)

        # Reset and verify clean slate, then import
        self.reset_fleet()
        st, _, _, _ = req("POST", "/_test/import", exported, timeout=10.0)
        self.assertEqual(st, 204)

        # Invalid import changes nothing
        st, _, b, _ = req("POST", "/_test/import", {"bogus": True})
        self.assert_error(st, b, 422, "validation_failed")

        # Historical query as_of=2 still shows open exposure with via=["api"]
        st, _, e2, _ = req("GET", "/exposures?as_of=2", token=self.OPS)
        self.assertEqual(len(e2["exposures"]), 1)
        self.assertEqual(e2["exposures"][0]["via"], ["api"])

        # Summary at current day 5 shows 0 open
        st, _, s5, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(s5["day"], 5)
        self.assertEqual(s5["open_exposures"], 0)

        # Idempotent replay works after import
        st, _, r_rep, _ = req(
            "POST",
            "/releases",
            {
                "ecosystem": "wren",
                "package": "api",
                "version": "1.0.0",
                "day": 1,
                "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
            },
            token=self.FEED,
            idem_key=k_rel,
        )
        self.assertEqual(st, 201)
        self.assertEqual(r_rep, r_api)

    def test_concurrent_retries_and_as_of_reads(self) -> None:
        self.release("libz", "1.0.0", day=0, eco="wren")
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "2.0.0"}], sev=80, day=1, eco="wren")
        self.scan("d1", 1, [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}])

        k_rel = new_key("conc-rel")
        payload = {
            "ecosystem": "wren",
            "package": "api",
            "version": "1.0.0",
            "day": 2,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
        }

        def post_rel(_: int):
            return req("POST", "/releases", payload, token=self.FEED, idem_key=k_rel)

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(post_rel, range(10)))
        first_body = results[0][2]
        for st, _, b, _ in results:
            self.assertEqual(st, 201)
            self.assertEqual(b, first_body)

        # Concurrent historical reads
        def read_hist(i: int):
            ep = "/summary?as_of=1" if i % 2 == 0 else "/exposures?as_of=1"
            return req("GET", ep, token=self.OPS)

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
            reads = list(pool.map(read_hist, range(20)))
        for st, _, b, _ in reads:
            self.assertEqual(st, 200, f"concurrent historical read failed: {st} {b}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
