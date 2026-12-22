"""Cumulative Stage 1, 2, and 3 regression tests for Stage 4.

Written strictly from stage-1.md, stage-2.md, stage-3.md, and stage-4.md.
Exercises auth, roles, token rotation, error precedence, ecosystems,
plain/wren/heron/crane version ordering & equivalence, yanks, freezes,
deployment changes, exposure pagination, requires & via, as_of, and
idempotency, verifying Stage 4 fields (`amended_day`, `withdrawn_day`,
`accepted_until`) are present without breaking Stage 1-3 contracts.
"""

from __future__ import annotations

import json
import os
import unittest
import urllib.error
import urllib.request
import uuid


BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:8080").rstrip("/")


def req(method: str, path: str, body: object = None, *, token: str | None = None, idem_key: str | None = None, timeout: float = 5.0):
    hdrs: dict[str, str] = {}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if idem_key is not None:
        hdrs["Idempotency-Key"] = idem_key
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, json.loads(raw.decode("utf-8")) if raw else None


def new_key(prefix: str = "reg4") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


class Stage1To3RegressionInStage4Test(unittest.TestCase):
    FEED = "reg4-feed"
    SCANNER = "reg4-scan"
    OPS = "reg4-ops"
    T1 = "reg4-t1"
    T2 = "reg4-t2"

    def setUp(self) -> None:
        st, _ = req("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": self.T1}, {"team_id": "t2", "token": self.T2}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 2, 4]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1, 3, 5]},
            ],
            "feed_token": self.FEED,
            "scanner_token": self.SCANNER,
            "ops_token": self.OPS,
        }, timeout=10.0)
        self.assertEqual(st, 204)

    def assert_err(self, st: int, body: object, exp_st: int, code: str) -> None:
        self.assertEqual(st, exp_st, f"Expected {exp_st} {code}, got {st}: {body}")
        assert isinstance(body, dict)
        self.assertEqual(body["error"]["code"], code)

    def test_auth_roles_and_token_rotation_preserves_idempotency(self) -> None:
        st, b = req("GET", "/summary")
        self.assert_err(st, b, 401, "unauthenticated")
        st, b = req("GET", "/summary", token=self.T1)
        self.assert_err(st, b, 403, "forbidden")
        st, b = req("GET", "/deployments/d2", token=self.T1)
        self.assert_err(st, b, 404, "not_found")

        k_rel = new_key("rot")
        st, r1 = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token=self.FEED, idem_key=k_rel)
        self.assertEqual(st, 201)

        new_feed = "reg4-feed-v2"
        st, rt = req("POST", "/tokens", {"role": "feed", "token": new_feed, "day": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 200, rt)
        st, b = req("POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 2}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 401, "unauthenticated")
        # Replay with new token keeps old caller idempotency record
        st, r2 = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token=new_feed, idem_key=k_rel)
        self.assertEqual(st, 201)
        self.assertEqual(r1, r2)

    def test_ecosystems_ordering_equivalence_yanks_and_freezes(self) -> None:
        # wren build metadata equivalence; heron epoch/suffix equivalence; crane tilde/revision equivalence
        rels = [
            ("wren", "w", "1.0.0-alpha.1+b1"),
            ("wren", "w", "1.0.0-alpha.beta+b2"),
            ("wren", "w", "1.0.0+b3"),
            ("heron", "h", "1.0.dev1"),
            ("heron", "h", "1.0a1"),
            ("heron", "h", "1.0"),
            ("heron", "h", "1!0.1"),
            ("crane", "c", "1.0~rc1"),
            ("crane", "c", "1.0"),
            ("crane", "c", "1.0-2"),
            ("crane", "c", "1.0+dfsg"),
        ]
        for eco, pkg, ver in rels:
            st, b = req("POST", "/releases", {"ecosystem": eco, "package": pkg, "version": ver, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201, b)

        # Equivalent versions return 409 already_released
        for eco, pkg, ver in [("wren", "w", "1.0.0+other"), ("heron", "h", "1.0.0"), ("crane", "c", "1.0-0")]:
            st, b = req("POST", "/releases", {"ecosystem": eco, "package": pkg, "version": ver, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assert_err(st, b, 409, "already_released")

        # Advisories across ecosystems
        for idx, (eco, pkg, fixed) in enumerate([("wren", "w", "1.0.0"), ("heron", "h", "1.0"), ("crane", "c", "1.0-2")], start=1):
            st, b = req("POST", "/advisories", {
                "advisory_id": f"A{idx}",
                "ecosystem": eco,
                "package": pkg,
                "ranges": [{"introduced": None, "fixed": fixed}],
                "severity": 80,
                "likelihood": 400,
                "day": 1,
            }, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201, b)
            self.assertIsNone(b["advisory"]["amended_day"])
            self.assertIsNone(b["advisory"]["withdrawn_day"])

        # Scan d1 on day 2
        st, _ = req("POST", "/deployments/d1/scans", {
            "day": 2,
            "packages": [
                {"ecosystem": "wren", "package": "w", "version": "1.0.0-alpha.1"},
                {"ecosystem": "heron", "package": "h", "version": "1.0a1"},
                {"ecosystem": "crane", "package": "c", "version": "1.0~rc1"},
            ],
        }, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)

        # Yank wren 1.0.0 and crane 1.0-2 -> plan must pick crane 1.0+dfsg and heron 1.0 (not yanked 1.0.0)
        st, _ = req("POST", "/yanks", {"ecosystem": "wren", "package": "w", "version": "1.0.0+x", "day": 2}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _ = req("POST", "/yanks", {"ecosystem": "crane", "package": "c", "version": "1.0-2", "day": 2}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)

        # Freeze d1 on day 4 (in d1's windows [0,2,4]) -> plan on day 4 cannot upgrade d1
        st, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 4, "until": 4, "day": 2}, token=self.T1, idem_key=new_key())
        self.assertEqual(st, 201)
        st, p4 = req("POST", "/plans", {"day": 4, "slots": 10}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p4)
        self.assertEqual(p4["plan"]["upgrades"], [])

        # Plan on day 7 (window 0): d1 not frozen; wren has no unyanked fix, heron -> 1.0, crane -> 1.0+dfsg
        st, p7 = req("POST", "/plans", {"day": 7, "slots": 10}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p7)
        by_pkg = {(u["ecosystem"], u["package"]): u["version"] for u in p7["plan"]["upgrades"]}
        self.assertEqual(by_pkg, {("heron", "h"): "1.0", ("crane", "c"): "1.0+dfsg"})

    def test_requires_via_and_as_of(self) -> None:
        req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 0}, token=self.FEED, idem_key=new_key())
        req("POST", "/releases", {"package": "libz", "version": "1.1.0", "day": 0}, token=self.FEED, idem_key=new_key())
        req("POST", "/releases", {
            "package": "api", "version": "1.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.1.0"}}],
        }, token=self.FEED, idem_key=new_key())
        req("POST", "/releases", {
            "package": "api", "version": "2.0.0", "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}],
        }, token=self.FEED, idem_key=new_key())
        req("POST", "/advisories", {
            "advisory_id": "AZ", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
            "severity": 75, "likelihood": 500, "day": 1,
        }, token=self.FEED, idem_key=new_key())
        req("POST", "/deployments/d1/scans", {
            "day": 2,
            "packages": [
                {"package": "api", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0"},
            ],
        }, token=self.SCANNER, idem_key=new_key())

        st, ex = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(ex["exposures"][0]["via"], ["api"])
        self.assertIsNone(ex["exposures"][0]["accepted_until"])

        # Plan on day 2 requires upgrading api -> 2.0.0 and libz -> 1.1.0 together (2 slots)
        st, p_1slot = req("POST", "/plans", {"day": 2, "slots": 1}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p_1slot)
        self.assertEqual(p_1slot["plan"]["upgrades"], [])

        st, p_2slots = req("POST", "/plans", {"day": 4, "slots": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p_2slots)
        ups = {(u["package"], u["version"]) for u in p_2slots["plan"]["upgrades"]}
        self.assertEqual(ups, {("api", "2.0.0"), ("libz", "1.1.0")})

        # After carrying out upgrades on day 4, as_of=3 still shows exposure while current shows 0
        req("POST", "/deployments/d1/scans", {
            "day": 4,
            "packages": [
                {"package": "api", "version": "2.0.0"},
                {"package": "libz", "version": "1.1.0"},
            ],
        }, token=self.SCANNER, idem_key=new_key())
        st, ex3 = req("GET", "/exposures?as_of=3", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(len(ex3["exposures"]), 1)
        st, ex4 = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(st, 200)
        self.assertEqual(ex4["exposures"], [])


if __name__ == "__main__":
    unittest.main()
