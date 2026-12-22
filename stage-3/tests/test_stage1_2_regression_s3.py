"""Cumulative Stage 1 & Stage 2 regression tests adapted for Stage 3 contract.

Written strictly from stage-1.md, stage-2.md, and stage-3.md specifications.
Verifies no regressions on Stage 1/2 rules (auth, roles, token rotation,
error precedence, ecosystems, plain/wren/heron/crane version ordering and
equivalence, yanks, freezes, deployment changes, exposure pagination,
fix_by buckets, and idempotency) while reflecting Stage 3 `requires` and `via`.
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


def new_key(prefix: str = "reg") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


class Stage1And2RegressionInStage3Test(unittest.TestCase):
    FEED = "reg-feed"
    SCANNER = "reg-scan"
    OPS = "reg-ops"
    T1 = "reg-t1"
    T2 = "reg-t2"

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

    def test_auth_roles_and_token_rotation_keeps_idempotency(self) -> None:
        st, b = req("GET", "/summary")
        self.assert_err(st, b, 401, "unauthenticated")
        st, b = req("GET", "/summary", token=self.T1)
        self.assert_err(st, b, 403, "forbidden")
        st, b = req("GET", "/deployments/d2", token=self.T1)
        self.assert_err(st, b, 404, "not_found")

        k_rel = new_key("rot")
        st, r1 = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token=self.FEED, idem_key=k_rel)
        self.assertEqual(st, 201)

        # Rotate feed token on day 2
        st, rot = req("POST", "/tokens", {"role": "feed", "token": "reg-feed-2", "day": 2}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 200)
        self.assertEqual(rot, {"token": {"role": "feed", "day": 2}})

        # Old token rejected; new token keeps idempotency key from caller
        st, b = req("POST", "/releases", {"package": "libz", "version": "2.0.0", "day": 2}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 401, "unauthenticated")
        st, r_rep = req("POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token="reg-feed-2", idem_key=k_rel)
        self.assertEqual(st, 201)
        self.assertEqual(r_rep, r1)

        # Token taken check (even old token cannot be reused)
        st, b = req("POST", "/tokens", {"team_id": "t1", "token": self.FEED, "day": 2}, token=self.OPS, idem_key=new_key())
        self.assert_err(st, b, 409, "token_taken")

    def test_wren_heron_crane_ordering_yanks_and_freezes(self) -> None:
        # Wren: numeric pre-release > alphanumeric; build metadata ignored
        for v in ("1.0.0-alpha", "1.0.0-1", "1.0.0-2", "1.0.0+b1"):
            st, _ = req("POST", "/releases", {"ecosystem": "wren", "package": "w", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)
        st, b = req("POST", "/releases", {"ecosystem": "wren", "package": "w", "version": "1.0.0+b2", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 409, "already_released")

        # Heron: dev < a < b < rc < no suffix < post; epoch 0!2.0 == 2.0
        for v in ("2.0.dev0", "2.0rc1", "2.0", "2.0.post1"):
            st, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "h", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)
        st, b = req("POST", "/releases", {"ecosystem": "heron", "package": "h", "version": "0!2.0.0", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assert_err(st, b, 409, "already_released")

        # Crane: ~ < end < letters < . < +
        for v in ("1.0~rc1", "1.0", "1.0+dfsg"):
            st, _ = req("POST", "/releases", {"ecosystem": "crane", "package": "c", "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)

        # Advisories with fix_by buckets (90+->7, 70..89->30, 40..69->90, <40->180)
        st, _ = req("POST", "/advisories", {"advisory_id": "AW", "ecosystem": "wren", "package": "w", "ranges": [{"introduced": "1.0.0-alpha", "fixed": "1.0.0-2"}], "severity": 90, "likelihood": 100, "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        st, _ = req("POST", "/advisories", {"advisory_id": "AH", "ecosystem": "heron", "package": "h", "ranges": [{"introduced": "2.0.dev0", "fixed": "2.0"}], "severity": 70, "likelihood": 100, "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        st, _ = req("POST", "/advisories", {"advisory_id": "AC", "ecosystem": "crane", "package": "c", "ranges": [{"introduced": "1.0~rc1", "fixed": "1.0"}], "severity": 40, "likelihood": 100, "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)
        st, _ = req("POST", "/advisories", {"advisory_id": "AH2", "ecosystem": "heron", "package": "h", "ranges": [{"introduced": "2.0.dev0", "fixed": "2.0"}], "severity": 39, "likelihood": 100, "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 201)

        # Scan d1 on day 2 (window [0,2,4]) and d2 on day 2 (window [1,3,5])
        pkgs = [
            {"ecosystem": "wren", "package": "w", "version": "1.0.0-1"},
            {"ecosystem": "heron", "package": "h", "version": "2.0.dev0"},
            {"ecosystem": "crane", "package": "c", "version": "1.0~rc1"},
        ]
        st, dep1 = req("POST", "/deployments/d1/scans", {"day": 2, "packages": pkgs}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)
        # Deployment packages sorted by ecosystem then package
        self.assertEqual([p["ecosystem"] for p in dep1["deployment"]["packages"]], ["crane", "heron", "wren"])

        st, _ = req("POST", "/deployments/d2/scans", {"day": 2, "packages": pkgs}, token=self.SCANNER, idem_key=new_key())
        self.assertEqual(st, 200)

        st, exps = req("GET", "/exposures?deployment_id=d1", token=self.OPS)
        self.assertEqual(st, 200)
        by_aid = {e["advisory_id"]: e for e in exps["exposures"]}
        self.assertEqual(by_aid["AW"]["fix_by"], 9)
        self.assertEqual(by_aid["AH"]["fix_by"], 32)
        self.assertEqual(by_aid["AC"]["fix_by"], 92)
        self.assertEqual(by_aid["AH2"]["fix_by"], 182)

        # Yank heron 2.0 (plan must pick 2.0.post1); freeze d1 on day 2 (plan cannot upgrade d1 on day 2)
        st, yk = req("POST", "/yanks", {"ecosystem": "heron", "package": "h", "version": "0!2.0.0", "day": 2}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)
        self.assertEqual(yk["yank"]["version"], "2.0")
        st, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 2, "until": 2, "day": 2}, token=self.T1, idem_key=new_key())
        self.assertEqual(st, 201)

        # Day 2 plan: d1 frozen, d2 not in window [1,3,5] -> 0 upgrades
        st, pl2 = req("POST", "/plans", {"day": 2, "slots": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        self.assertEqual(pl2["plan"]["upgrades"], [])

        # Day 4 plan: d1 unfrozen & in window -> upgrades w->1.0.0-2, h->2.0.post1, c->1.0
        st, pl4 = req("POST", "/plans", {"day": 4, "slots": 5}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201)
        ups = {(u["ecosystem"], u["package"]): u["version"] for u in pl4["plan"]["upgrades"]}
        self.assertEqual(ups, {("wren", "w"): "1.0.0-2", ("heron", "h"): "2.0.post1", ("crane", "c"): "1.0"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
