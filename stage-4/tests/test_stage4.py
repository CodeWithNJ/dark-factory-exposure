"""Black-box HTTP acceptance tests for Exposure Stage 4.

Written strictly from stage-1.md, stage-2.md, stage-3.md, and stage-4.md
specifications without reading any Stage 4 implementation code.

Run:
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest stage-4/tests/test_stage4.py -v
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
            parsed = json.loads(raw.decode("utf-8")) if raw else None
            return resp.status, dict(resp.headers), parsed, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else None
        except Exception:
            parsed = raw.decode("utf-8", errors="replace")
        return exc.code, dict(exc.headers), parsed, raw


def new_key(prefix: str = "s4") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


class Stage4AcceptanceTest(unittest.TestCase):
    FEED = "s4-feed"
    SCANNER = "s4-scanner"
    OPS = "s4-ops"
    T1 = "s4-t1"
    T2 = "s4-t2"

    def setUp(self) -> None:
        st, _, b, _ = req(
            "POST",
            "/_test/reset",
            {
                "teams": [
                    {"team_id": "t1", "token": self.T1},
                    {"team_id": "t2", "token": self.T2},
                ],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
                    {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 3, 5]},
                ],
                "feed_token": self.FEED,
                "scanner_token": self.SCANNER,
                "ops_token": self.OPS,
            },
            timeout=10.0,
        )
        self.assertEqual(st, 204, f"reset failed: {st} {b}")

    def assert_err(self, st: int, body: object, exp_st: int, code: str) -> None:
        self.assertEqual(st, exp_st, f"expected {exp_st} {code}, got {st} {body}")
        self.assertIsInstance(body, dict)
        assert isinstance(body, dict)
        self.assertIn("error", body)
        self.assertEqual(body["error"]["code"], code)
        self.assertIsInstance(body["error"].get("message"), str)

    def _release(self, pkg: str, ver: str, day: int, *, eco: str = "plain", requires: list[dict] | None = None):
        payload: dict[str, object] = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
        if requires is not None:
            payload["requires"] = requires
        st, _, b, _ = req("POST", "/releases", payload, token=self.FEED, idem_key=new_key("rel"))
        self.assertEqual(st, 201, f"release failed: {st} {b}")
        return b["release"]

    def _advisory(
        self,
        adv_id: str,
        pkg: str,
        ranges: list[dict],
        severity: int,
        day: int,
        *,
        eco: str = "plain",
        likelihood: int = 500,
    ):
        st, _, b, _ = req(
            "POST",
            "/advisories",
            {
                "advisory_id": adv_id,
                "ecosystem": eco,
                "package": pkg,
                "ranges": ranges,
                "severity": severity,
                "likelihood": likelihood,
                "day": day,
            },
            token=self.FEED,
            idem_key=new_key("adv"),
        )
        self.assertEqual(st, 201, f"advisory failed: {st} {b}")
        return b["advisory"]

    def _scan(self, dep_id: str, day: int, packages: list[dict]):
        st, _, b, _ = req(
            "POST",
            f"/deployments/{dep_id}/scans",
            {"day": day, "packages": packages},
            token=self.SCANNER,
            idem_key=new_key("scan"),
        )
        self.assertEqual(st, 200, f"scan failed: {st} {b}")
        return b["deployment"]

    # ------------------------------------------------------------------
    # 1. Amendments & Withdrawals
    # ------------------------------------------------------------------

    def test_advisory_fields_amendments_and_withdrawals(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._release("libz", "1.2.0", 0)
        self._release("libz", "1.3.0", 0)
        adv = self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 2)
        self.assertIsNone(adv["amended_day"])
        self.assertIsNone(adv["withdrawn_day"])

        # Auth, path, body, and idempotency checks on amendments
        st, _, b, _ = req("POST", "/advisories/A1/amendments", {"day": 3, "severity": 80}, idem_key=new_key())
        self.assert_err(st, b, 401, "unauthenticated")
        for tok in (self.OPS, self.SCANNER, self.T1):
            st, _, b, _ = req("POST", "/advisories/A1/amendments", {"day": 3, "severity": 80}, token=tok, idem_key=new_key())
            self.assert_err(st, b, 403, "forbidden")
        st, _, b, _ = req("POST", "/advisories/NOPE/amendments", {"day": 3, "severity": 80}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 404, "not_found")
        # Precedence: 404 before body validation and stale_time
        st, _, b, _ = req("POST", "/advisories/NOPE/amendments", {"day": -1}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 404, "not_found")

        # Body validation: missing ranges and severity, extra field, invalid severity, invalid ranges
        for bad_body in (
            {"day": 3},
            {"day": 3, "severity": 80, "extra": 1},
            {"day": 3, "severity": 101},
            {"day": 3, "severity": -1},
            {"day": 3, "ranges": []},
            {"day": 3, "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
            {"day": 3, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0", "extra": 1}]},
        ):
            st, _, b, _ = req("POST", "/advisories/A1/amendments", bad_body, token=self.FEED, idem_key=new_key())
            self.assert_err(st, b, 422, "validation_failed")
        st, _, b, _ = req("POST", "/advisories/A1/amendments", {"day": 3, "severity": 80}, token=self.FEED)
        self.assert_err(st, b, 422, "validation_failed")

        # Amend severity only on day 5
        k_am1 = new_key("am1")
        st, _, b1, _ = req("POST", "/advisories/A1/amendments", {"day": 5, "severity": 85}, token=self.FEED, idem_key=k_am1)
        self.assertEqual(st, 200, b1)
        self.assertEqual(b1["advisory"]["severity"], 85)
        self.assertEqual(b1["advisory"]["ranges"], [{"introduced": "1.0.0", "fixed": "1.2.0"}])
        self.assertEqual(b1["advisory"]["amended_day"], 5)
        self.assertIsNone(b1["advisory"]["withdrawn_day"])

        # Amend ranges only on day 7
        st, _, b2, _ = req(
            "POST",
            "/advisories/A1/amendments",
            {"day": 7, "ranges": [{"introduced": "1.0.0", "fixed": "1.3.0"}]},
            token=self.FEED,
            idem_key=new_key("am2"),
        )
        self.assertEqual(st, 200, b2)
        self.assertEqual(b2["advisory"]["severity"], 85)
        self.assertEqual(b2["advisory"]["ranges"], [{"introduced": "1.0.0", "fixed": "1.3.0"}])
        self.assertEqual(b2["advisory"]["amended_day"], 7)

        # Idempotency key reuse on different body -> 409 idempotency_key_reuse; repeat on same -> original 200 even after day rises
        st, _, b_reuse, _ = req("POST", "/advisories/A1/amendments", {"day": 7, "severity": 99}, token=self.FEED, idem_key=k_am1)
        self.assert_err(st, b_reuse, 409, "idempotency_key_reuse")
        st, _, b_rep, _ = req("POST", "/advisories/A1/amendments", {"day": 5, "severity": 85}, token=self.FEED, idem_key=k_am1)
        self.assertEqual(st, 200)
        self.assertEqual(b_rep, b1)

        # Stale time on amendment
        st, _, b_stale, _ = req("POST", "/advisories/A1/amendments", {"day": 6, "severity": 50}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b_stale, 409, "stale_time")

        # Withdrawal checks: auth, 404, 422 (extra fields), valid 200, then 409 withdrawn on amend/withdraw/exploited
        st, _, b, _ = req("POST", "/advisories/A1/withdrawal", {"day": 10}, token=self.OPS, idem_key=new_key())
        self.assert_err(st, b, 403, "forbidden")
        st, _, b, _ = req("POST", "/advisories/NOPE/withdrawal", {"day": 10}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 404, "not_found")
        st, _, b, _ = req("POST", "/advisories/A1/withdrawal", {"day": 10, "extra": True}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 422, "validation_failed")
        st, _, b, _ = req("POST", "/advisories/A1/withdrawal", {"day": 6}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 409, "stale_time")

        k_wd = new_key("wd")
        st, _, bw, _ = req("POST", "/advisories/A1/withdrawal", {"day": 10}, token=self.FEED, idem_key=k_wd)
        self.assertEqual(st, 200, bw)
        self.assertEqual(bw["advisory"]["amended_day"], 7)
        self.assertEqual(bw["advisory"]["withdrawn_day"], 10)

        # Re-withdrawing, amending, or flagging a withdrawn advisory -> 409 withdrawn
        st, _, b, _ = req("POST", "/advisories/A1/withdrawal", {"day": 11}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 409, "withdrawn")
        st, _, b, _ = req("POST", "/advisories/A1/amendments", {"day": 11, "severity": 90}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 409, "withdrawn")
        st, _, b, _ = req("POST", "/advisories/A1/exploited", {"day": 11}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 409, "withdrawn")

        # GET /advisories/{id} still returns the withdrawn advisory
        st, _, bg, _ = req("GET", "/advisories/A1", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(bg["advisory"]["withdrawn_day"], 10)
        self.assertEqual(bg["advisory"]["amended_day"], 7)

        # Replay of withdrawal idempotency key after day=11 still returns 200
        st, _, bw_rep, _ = req("POST", "/advisories/A1/withdrawal", {"day": 10}, token=self.FEED, idem_key=k_wd)
        self.assertEqual(st, 200)
        self.assertEqual(bw_rep, bw)

    # ------------------------------------------------------------------
    # 2. Exploits Found Late (since)
    # ------------------------------------------------------------------

    def test_exploited_since_validation_and_semantics(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], 80, 10)
        self._scan("d1", 10, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

        # Invalid since values -> 422 validation_failed
        for bad_since in (-1, 31, None, "20", True, 12.5):
            st, _, b, _ = req(
                "POST",
                "/advisories/A1/exploited",
                {"day": 30, "since": bad_since},
                token=self.FEED,
                idem_key=new_key(),
            )
            self.assert_err(st, b, 422, "validation_failed")

        # since before publication -> 409 before_publication (and does not advance highest day or flag advisory)
        k_bp = new_key("bp")
        st, _, b, _ = req(
            "POST",
            "/advisories/A1/exploited",
            {"day": 30, "since": 9},
            token=self.FEED,
            idem_key=k_bp,
        )
        self.assert_err(st, b, 409, "before_publication")

        # Confirm highest_day did not advance to 30
        st, _, b, _ = req(
            "POST",
            "/advisories/A1/exploited",
            {"day": 20, "since": 12},
            token=self.FEED,
            idem_key=new_key(),
        )
        self.assertEqual(st, 200, b)
        self.assertEqual(b["advisory"]["exploited_day"], 12)
        self.assertIsNone(b["advisory"]["amended_day"])
        self.assertIsNone(b["advisory"]["withdrawn_day"])

        # Replay of 409 before_publication still returns 409 before_publication
        st, _, b_rep, _ = req(
            "POST",
            "/advisories/A1/exploited",
            {"day": 30, "since": 9},
            token=self.FEED,
            idem_key=k_bp,
        )
        self.assert_err(st, b_rep, 409, "before_publication")

        # Historical view: as_of=11 -> exploited=false; as_of=12 -> exploited=true; known=15&as_of=12 -> exploited=false
        _, _, ex_11, _ = req("GET", "/exposures?as_of=11", token=self.OPS)
        self.assertFalse(ex_11["exposures"][0]["exploited"])
        _, _, sum_11, _ = req("GET", "/summary?as_of=11", token=self.OPS)
        self.assertEqual(sum_11["exploited_open"], 0)
        self.assertEqual(sum_11["risk"], 3 * 80 * 1 * 1)

        _, _, ex_12, _ = req("GET", "/exposures?as_of=12", token=self.OPS)
        self.assertTrue(ex_12["exposures"][0]["exploited"])
        _, _, sum_12, _ = req("GET", "/summary?as_of=12", token=self.OPS)
        self.assertEqual(sum_12["exploited_open"], 1)
        self.assertEqual(sum_12["risk"], 3 * 80 * 10 * 1)

        _, _, ex_known15, _ = req("GET", "/exposures?as_of=12&known=15", token=self.OPS)
        self.assertFalse(ex_known15["exposures"][0]["exploited"])
        _, _, sum_known15, _ = req("GET", "/summary?as_of=12&known=15", token=self.OPS)
        self.assertEqual(sum_known15["exploited_open"], 0)
        self.assertEqual(sum_known15["risk"], 3 * 80 * 1 * 1)

    # ------------------------------------------------------------------
    # 3. Exposures Over Time, Same-Day Moment Order, Dynamic fix_by
    # ------------------------------------------------------------------

    def test_moment_order_same_day_reopen_and_dynamic_fix_by(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._release("libz", "1.2.0", 0)
        self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 2)
        self._scan("d1", 5, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

        _, _, e5, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(e5["exposures"][0]["opened_day"], 5)
        self.assertEqual(e5["exposures"][0]["fix_by"], 35)  # 5 + 30

        # Same day (day 10): amend out of range (closes), then amend back into range (reopens on day 10!)
        req(
            "POST",
            "/advisories/A1/amendments",
            {"day": 10, "ranges": [{"introduced": "1.1.0", "fixed": "1.2.0"}]},
            token=self.FEED,
            idem_key=new_key(),
        )
        req(
            "POST",
            "/advisories/A1/amendments",
            {"day": 10, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]},
            token=self.FEED,
            idem_key=new_key(),
        )
        _, _, e10, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(e10["exposures"][0]["opened_day"], 10)
        self.assertEqual(e10["exposures"][0]["fix_by"], 40)

        # Past day 9 still sees opened_day=5
        _, _, e9, _ = req("GET", "/exposures?as_of=9", token=self.OPS)
        self.assertEqual(e9["exposures"][0]["opened_day"], 5)
        self.assertEqual(e9["exposures"][0]["fix_by"], 35)

        # Severity amendment on day 18 from 75 (+30) to 95 (+7) moves fix_by from 40 to 17 -> overdue immediately!
        req("POST", "/advisories/A1/amendments", {"day": 18, "severity": 95}, token=self.FEED, idem_key=new_key())
        _, _, e18, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(e18["exposures"][0]["fix_by"], 17)
        self.assertTrue(e18["exposures"][0]["overdue"])
        _, _, s18, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(s18["overdue"], 1)
        self.assertEqual(s18["risk"], 3 * 95 * 1 * 5)

        # Prior day 17 still uses pre-amendment severity 75 -> fix_by 40, not overdue
        _, _, e17, _ = req("GET", "/exposures?as_of=17", token=self.OPS)
        self.assertEqual(e17["exposures"][0]["fix_by"], 40)
        self.assertFalse(e17["exposures"][0]["overdue"])

        # Amend severity down on day 20 to 50 (+90) -> fix_by moves to 100, no longer overdue!
        req("POST", "/advisories/A1/amendments", {"day": 20, "severity": 50}, token=self.FEED, idem_key=new_key())
        _, _, e20, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(e20["exposures"][0]["fix_by"], 100)
        self.assertFalse(e20["exposures"][0]["overdue"])

        # Withdraw on day 21 -> exposure vanishes now, remains open on as_of=20
        req("POST", "/advisories/A1/withdrawal", {"day": 21}, token=self.FEED, idem_key=new_key())
        _, _, e21, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(e21["exposures"], [])
        _, _, e20_now, _ = req("GET", "/exposures?as_of=20", token=self.OPS)
        self.assertEqual(len(e20_now["exposures"]), 1)

    # ------------------------------------------------------------------
    # 4. Late Scans & Known/as_of Cutoff Semantics
    # ------------------------------------------------------------------

    def test_late_scans_backfill_gap_and_known_cutoff(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._release("libz", "1.2.0", 0)
        self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 75, 2)

        # First scan at day 20 (highest_day becomes 20)
        self._scan("d1", 20, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

        # Boundary checks: day=5 (20-15) -> 409 stale_time; day=6 (20-14) -> 200
        st, _, b, _ = req(
            "POST",
            "/deployments/d1/scans",
            {"day": 5, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
            token=self.SCANNER,
            idem_key=new_key(),
        )
        self.assert_err(st, b, 409, "stale_time")

        # Non-scan endpoints still reject day < 20
        st, _, b, _ = req("POST", "/releases", {"package": "extra", "version": "1.0.0", "day": 19}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 409, "stale_time")
        st, _, b, _ = req("POST", "/deployments/d1/changes", {"day": 19, "criticality": 4}, token=self.OPS, idem_key=new_key())
        self.assert_err(st, b, 409, "stale_time")

        # Late scan at day 6 reporting vulnerable 1.0.0 -> backfills opened_day to 6 (continuous through day 20)!
        k_late6 = new_key("late6")
        st, _, dep6, _ = req(
            "POST",
            "/deployments/d1/scans",
            {"day": 6, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
            token=self.SCANNER,
            idem_key=k_late6,
        )
        self.assertEqual(st, 200, dep6)
        self.assertEqual(dep6["deployment"]["last_scan_day"], 20)

        _, _, ex_now, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(ex_now["exposures"][0]["opened_day"], 6)
        self.assertEqual(ex_now["exposures"][0]["fix_by"], 36)

        # Late scan on day 12 reporting fixed 1.2.0 creates a gap [12, 20) -> current opened_day becomes 20!
        self._scan("d1", 12, [{"ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        _, _, ex_after_gap, _ = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(ex_after_gap["exposures"][0]["opened_day"], 20)
        self.assertEqual(ex_after_gap["exposures"][0]["fix_by"], 50)

        # Deployment view at as_of=15 shows day 12 scan (fixed 1.2.0) and last_scan_day=12
        _, _, dep_15, _ = req("GET", "/deployments/d1?as_of=15", token=self.T1)
        self.assertEqual(dep_15["deployment"]["last_scan_day"], 12)
        self.assertEqual(dep_15["deployment"]["packages"][0]["version"], "1.2.0")

        # Known cutoff: day=20 scan was the FIRST accepted request with day > 19.
        # Both day=6 and day=12 scans were accepted AFTER the day=20 scan!
        # So as_of=12&known=19 must NOT see day=6 or day=12 scans!
        _, _, dep_12_k19, _ = req("GET", "/exposures?as_of=12&known=19", token=self.OPS)
        self.assertEqual(dep_12_k19["exposures"], [])
        _, _, dep_12_k20, _ = req("GET", "/exposures?as_of=12&known=20", token=self.OPS)
        self.assertEqual(dep_12_k20["exposures"], [])
        _, _, dep_8_k19, _ = req("GET", "/exposures?as_of=8&known=19", token=self.OPS)
        self.assertEqual(dep_8_k19["exposures"], [])
        _, _, dep_8_k20, _ = req("GET", "/exposures?as_of=8&known=20", token=self.OPS)
        self.assertEqual(len(dep_8_k20["exposures"]), 1)
        self.assertEqual(dep_8_k20["exposures"][0]["opened_day"], 6)

        # Advance highest_day to 30, verify k_late6 still replays 200 even though 30 - 6 > 14!
        self._release("other", "1.0.0", 30)
        st, _, dep6_rep, _ = req(
            "POST",
            "/deployments/d1/scans",
            {"day": 6, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]},
            token=self.SCANNER,
            idem_key=k_late6,
        )
        self.assertEqual(st, 200)
        self.assertEqual(dep6_rep, dep6)

    def test_known_validation_and_refused_requests_do_not_trigger_cutoff(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], 80, 1)
        self._scan("d1", 5, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

        # Refused request with day=50 must NOT affect known cutoff
        st, _, _, _ = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 50}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 409)

        # Validation of known and as_of
        for ep in ("/exposures", "/summary"):
            st, _, b, _ = req("GET", f"{ep}?known=3", token=self.OPS)
            self.assert_err(st, b, 422, "validation_failed")
            st, _, b, _ = req("GET", f"{ep}?as_of=4&known=3", token=self.OPS)
            self.assert_err(st, b, 422, "validation_failed")
            st, _, b, _ = req("GET", f"{ep}?as_of=3&known=6", token=self.OPS)
            self.assert_err(st, b, 422, "validation_failed")
            st, _, b, _ = req("GET", f"{ep}?as_of=3&known=abc", token=self.OPS)
            self.assert_err(st, b, 422, "validation_failed")
            st, _, b, _ = req("GET", f"{ep}?as_of=5&known=5", token=self.OPS)
            self.assertEqual(st, 200, b)

    # ------------------------------------------------------------------
    # 5. Acceptances
    # ------------------------------------------------------------------

    def test_acceptances_lifecycle_expiry_multiple_and_errors(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._release("libz", "1.2.0", 0)
        self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 95, 1)
        self._advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 40, 1)
        self._scan("d1", 2, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self._scan("d2", 2, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

        # Initially accepted_until is null
        _, _, ex0, _ = req("GET", "/exposures?deployment_id=d1", token=self.T1)
        self.assertEqual(len(ex0["exposures"]), 2)
        for e in ex0["exposures"]:
            self.assertIsNone(e["accepted_until"])

        # Auth & ownership checks
        st, _, b, _ = req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 3}, idem_key=new_key())
        self.assert_err(st, b, 401, "unauthenticated")
        for tok in (self.FEED, self.SCANNER):
            st, _, b, _ = req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 3}, token=tok, idem_key=new_key())
            self.assert_err(st, b, 403, "forbidden")
        st, _, b, _ = req("POST", "/acceptances", {"deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 3}, token=self.T1, idem_key=new_key())
        self.assert_err(st, b, 404, "not_found")
        st, _, b, _ = req("POST", "/acceptances", {"deployment_id": "NOPE", "advisory_id": "A1", "until": 20, "day": 3}, token=self.OPS, idem_key=new_key())
        self.assert_err(st, b, 404, "not_found")

        # Body validation & missing idempotency key
        for bad in (
            {"deployment_id": "d1", "advisory_id": "A1", "until": 2, "day": 3},
            {"deployment_id": "d1", "advisory_id": "A1", "until": -1, "day": -1},
            {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 3, "extra": 1},
            {"deployment_id": "d1", "advisory_id": "A1", "day": 3},
        ):
            st, _, b, _ = req("POST", "/acceptances", bad, token=self.T1, idem_key=new_key())
            self.assert_err(st, b, 422, "validation_failed")
        st, _, b, _ = req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 3}, token=self.T1)
        self.assert_err(st, b, 422, "validation_failed")

        # Unknown advisory or non-exposed advisory -> 409 not_exposed
        st, _, b, _ = req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "NOPE", "until": 20, "day": 3}, token=self.T1, idem_key=new_key())
        self.assert_err(st, b, 409, "not_exposed")

        # Accept A1 on d1 from day 3 until day 12 (by team T1)
        k_acc = new_key("acc")
        st, _, ba, _ = req(
            "POST",
            "/acceptances",
            {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 3},
            token=self.T1,
            idem_key=k_acc,
        )
        self.assertEqual(st, 201, ba)
        self.assertEqual(ba["acceptance"], {"deployment_id": "d1", "advisory_id": "A1", "from": 3, "until": 12})

        # Second overlapping acceptance [5..15], then shorter [6..10] -> accepted_until is highest (15)
        st, _, _, _ = req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        st, _, _, _ = req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 6}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)

        # Advance to day 15 (past fix_by = 2 + 7 = 9): A1 on d1 is STILL accepted (until=15), so NOT overdue & weight=0
        req("POST", "/advisories/A1/exploited", {"day": 15}, token=self.FEED, idem_key=new_key())
        _, _, ex15, _ = req("GET", "/exposures?deployment_id=d1", token=self.T1)
        a1_15 = [e for e in ex15["exposures"] if e["advisory_id"] == "A1"][0]
        self.assertEqual(a1_15["accepted_until"], 15)
        self.assertTrue(a1_15["exploited"])
        self.assertFalse(a1_15["overdue"])

        # Summary on day 15: d1/A1 has weight 0, d1/A2 (sev 40, fix_by=92) has 3*40=120,
        # d2/A1 (sev 95, exploited, overdue > 9) has 5*95*10*5=23750, d2/A2 has 5*40=200
        _, _, sum15, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(sum15["open_exposures"], 4)
        self.assertEqual(sum15["overdue"], 1)  # only d2/A1, NOT d1/A1!
        self.assertEqual(sum15["exploited_open"], 2)  # d1/A1 and d2/A1 both exploited
        self.assertEqual(sum15["risk"], 120 + 23750 + 200)

        # Check known=5&as_of=4: only first acceptance [3..12] was known -> accepted_until=12
        _, _, ex_k5, _ = req("GET", "/exposures?deployment_id=d1&as_of=4&known=5", token=self.OPS)
        a1_k5 = [e for e in ex_k5["exposures"] if e["advisory_id"] == "A1"][0]
        self.assertEqual(a1_k5["accepted_until"], 12)

        # Advance to day 16 (acceptance expired!): d1/A1 now overdue and full weight!
        self._release("marker", "1.0.0", 16)
        _, _, ex16, _ = req("GET", "/exposures?deployment_id=d1", token=self.T1)
        a1_16 = [e for e in ex16["exposures"] if e["advisory_id"] == "A1"][0]
        self.assertIsNone(a1_16["accepted_until"])
        self.assertTrue(a1_16["overdue"])

        _, _, sum16, _ = req("GET", "/summary", token=self.OPS)
        self.assertEqual(sum16["overdue"], 2)
        self.assertEqual(sum16["risk"], 3 * 95 * 10 * 5 + 120 + 23750 + 200)

        # Stale time precedence vs 404 deployment_id in body
        st, _, b, _ = req("POST", "/acceptances", {"deployment_id": "NOPE", "advisory_id": "A1", "until": 20, "day": 15}, token=self.OPS, idem_key=new_key())
        self.assert_err(st, b, 409, "stale_time")

        # Replay of original k_acc still returns 201
        st, _, ba_rep, _ = req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 3}, token=self.T1, idem_key=k_acc)
        self.assertEqual(st, 201)
        self.assertEqual(ba_rep, ba)

    # ------------------------------------------------------------------
    # 6. Failed Upgrades & Acceptances in Plans
    # ------------------------------------------------------------------

    def test_failed_upgrades_and_plan_skips_accepted(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._release("libz", "1.2.0", 0)
        self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], 90, 1)
        self._scan("d1", 2, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

        # Plan on day 3 recommends upgrading d1 libz -> 1.2.0
        st, _, p3, _ = req("POST", "/plans", {"day": 3, "slots": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p3)
        self.assertEqual(len(p3["plan"]["upgrades"]), 1)

        # Team fails to carry out upgrade (no scan reported on day 3).
        # On day 4, d1 still runs 1.0.0 and plan can recommend it again!
        _, _, d1_now, _ = req("GET", "/deployments/d1", token=self.T1)
        self.assertEqual(d1_now["deployment"]["packages"][0]["version"], "1.0.0")

        st, _, p4, _ = req("POST", "/plans", {"day": 4, "slots": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p4)
        self.assertEqual(len(p4["plan"]["upgrades"]), 1)

        # Accept d1/A1 until day 10; plan on day 5 may return 0 upgrades because no unaccepted exposure exists!
        req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 5}, token=self.T1, idem_key=new_key())
        st, _, p5, _ = req("POST", "/plans", {"day": 5, "slots": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p5)
        self.assertEqual(p5["plan"]["upgrades"], [])

    # ------------------------------------------------------------------
    # 7. Concurrent Idempotency on Stage 4 Endpoints
    # ------------------------------------------------------------------

    def test_concurrent_stage4_idempotency(self) -> None:
        self._release("libz", "1.0.0", 0)
        self._advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": None}], 70, 1)
        self._scan("d1", 2, [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

        k_am = new_key("cam")
        k_ac = new_key("cac")

        def do_amend(_: int):
            return req("POST", "/advisories/A1/amendments", {"day": 3, "severity": 88}, token=self.FEED, idem_key=k_am)

        def do_accept(_: int):
            return req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 25, "day": 3}, token=self.T1, idem_key=k_ac)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            am_res = list(pool.map(do_amend, range(8)))
            ac_res = list(pool.map(do_accept, range(8)))

        for st, _, b, _ in am_res:
            self.assertEqual(st, 200)
            self.assertEqual(b, am_res[0][2])
        for st, _, b, _ in ac_res:
            self.assertEqual(st, 201)
            self.assertEqual(b, ac_res[0][2])


if __name__ == "__main__":
    unittest.main()
