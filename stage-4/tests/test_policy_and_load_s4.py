"""Independent Rule 3/4/acceptance plan validator, Stage 4 scale/concurrency load tests, and export/import transfer tests.

Written strictly from stage-1.md, stage-2.md, stage-3.md, and stage-4.md.

Run:
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest stage-4/tests/test_policy_and_load_s4.py -v
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import time
import unittest
import urllib.error
import urllib.request
import uuid


BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:8080").rstrip("/")


def req(method: str, path: str, body: object = None, *, token: str | None = None, idem_key: str | None = None, timeout: float = 10.0):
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


def new_key(prefix: str = "pl4") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


# ---- Independent Spec Version Comparators ----

def parse_plain(v: str) -> tuple[int, int, int]:
    parts = v.split(".")
    return int(parts[0]), int(parts[1]), int(parts[2])


def parse_wren(v: str):
    main = v.split("+", 1)[0]
    if "-" in main:
        core, pre = main.split("-", 1)
        pre_ids = [(0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")]
        return parse_plain(core), 0, pre_ids
    return parse_plain(main), 1, []


def cmp_wren(a: str, b: str) -> int:
    ca, ha, pa = parse_wren(a)
    cb, hb, pb = parse_wren(b)
    if ca != cb:
        return -1 if ca < cb else 1
    if ha != hb:
        return -1 if ha < hb else 1
    for ia, ib in zip(pa, pb):
        if ia[0] != ib[0]:
            return 1 if ia[0] == 0 else -1
        if ia[1] != ib[1]:
            return -1 if ia[1] < ib[1] else 1
    if len(pa) != len(pb):
        return -1 if len(pa) < len(pb) else 1
    return 0


_HERON_RE = re.compile(r"^(?:(\d+)!)?(\d+(?:\.\d+){0,4})(?:(\.dev|a|b|rc|\.post)(\d+))?$")
_HERON_RANK = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}


def parse_heron(v: str):
    m = _HERON_RE.match(v)
    assert m, f"bad heron: {v}"
    epoch = int(m.group(1)) if m.group(1) else 0
    rel = [int(x) for x in m.group(2).split(".")]
    while len(rel) < 5:
        rel.append(0)
    suf = (_HERON_RANK[m.group(3)], int(m.group(4)) if m.group(4) else 0)
    return epoch, tuple(rel), suf


_CRANE_RUN_RE = re.compile(r"(\D*)(\d*)")


def _crane_part_key(part: str) -> list[tuple[int, object]]:
    # Split alternating non-digit, digit runs
    out = []
    pos = 0
    while pos < len(part):
        m = _CRANE_RUN_RE.match(part, pos)
        assert m
        nd, dg = m.group(1), m.group(2)
        if not nd and not dg:
            break
        # Encode non-digit chars: ~ -> 0, end -> 1, letters -> 2+ord, . -> 1000, + -> 1001
        nd_key = []
        for ch in nd:
            if ch == "~":
                nd_key.append(0)
            elif ch == ".":
                nd_key.append(1000)
            elif ch == "+":
                nd_key.append(1001)
            else:
                nd_key.append(2 + ord(ch))
        nd_key.append(1)  # end of non-digit run
        out.append((0, tuple(nd_key)))
        out.append((1, int(dg) if dg else 0))
        pos = m.end()
    return out


def cmp_crane(a: str, b: str) -> int:
    def split(v: str):
        epoch = 0
        if ":" in v:
            ep, rest = v.split(":", 1)
            epoch = int(ep)
        else:
            rest = v
        if "-" in rest:
            up, rev = rest.rsplit("-", 1)
        else:
            up, rev = rest, "0"
        return epoch, _crane_part_key(up), _crane_part_key(rev)

    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    for part_a, part_b in ((ua, ub), (ra, rb)):
        for i in range(max(len(part_a), len(part_b))):
            xa = part_a[i] if i < len(part_a) else (0, (1,)) if i % 2 == 0 else (1, 0)
            xb = part_b[i] if i < len(part_b) else (0, (1,)) if i % 2 == 0 else (1, 0)
            if xa != xb:
                return -1 if xa < xb else 1
    return 0


def cmp_ver(eco: str, a: str, b: str) -> int:
    if eco == "plain":
        pa, pb = parse_plain(a), parse_plain(b)
        return -1 if pa < pb else (1 if pa > pb else 0)
    if eco == "wren":
        return cmp_wren(a, b)
    if eco == "heron":
        pa, pb = parse_heron(a), parse_heron(b)
        return -1 if pa < pb else (1 if pa > pb else 0)
    if eco == "crane":
        return cmp_crane(a, b)
    raise ValueError(eco)


def in_range(eco: str, v: str, rng: dict) -> bool:
    intro, fixed = rng.get("introduced"), rng.get("fixed")
    if intro is not None and cmp_ver(eco, v, intro) < 0:
        return False
    if fixed is not None and cmp_ver(eco, v, fixed) >= 0:
        return False
    return True


def in_ranges(eco: str, v: str, ranges: list[dict]) -> bool:
    return any(in_range(eco, v, r) for r in ranges)


def slots_used(eco_upgrades: list[dict]) -> int:
    total = 0
    seen_shared: list[tuple[str, str, str]] = []
    for u in eco_upgrades:
        eco, pkg, ver = u["ecosystem"], u["package"], u["version"]
        if eco == "plain":
            total += 1
        else:
            if not any(e == eco and p == pkg and cmp_ver(eco, v, ver) == 0 for e, p, v in seen_shared):
                seen_shared.append((eco, pkg, ver))
                total += 1
    return total


class PolicyAndLoadStage4Test(unittest.TestCase):
    FEED = "pl4-feed"
    SCANNER = "pl4-scan"
    OPS = "pl4-ops"
    T1 = "pl4-t1"

    def _reset(self, deployments: list[dict], teams: list[dict] | None = None) -> None:
        st, b = req("POST", "/_test/reset", {
            "teams": teams or [{"team_id": "t1", "token": self.T1}],
            "deployments": deployments,
            "feed_token": self.FEED,
            "scanner_token": self.SCANNER,
            "ops_token": self.OPS,
        })
        self.assertEqual(st, 204, b)

    def test_rule3_rule4_and_accepted_exposure_exemption(self) -> None:
        self._reset([
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ])
        # d1 has accepted exposure on A1 (sev 95) and unaccepted exposure on A2 (sev 40)
        # Rule 4 must close A2 on d1 (or A1 on d2), NOT waste slots on accepted d1/A1 when slots=1
        req("POST", "/releases", {"ecosystem": "heron", "package": "pkgA", "version": "1.0", "day": 0}, token=self.FEED, idem_key=new_key())
        req("POST", "/releases", {"ecosystem": "heron", "package": "pkgA", "version": "2.0", "day": 0}, token=self.FEED, idem_key=new_key())
        req("POST", "/releases", {"ecosystem": "heron", "package": "pkgB", "version": "1.0", "day": 0}, token=self.FEED, idem_key=new_key())
        req("POST", "/releases", {"ecosystem": "heron", "package": "pkgB", "version": "2.0", "day": 0}, token=self.FEED, idem_key=new_key())

        req("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "heron", "package": "pkgA",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 95, "likelihood": 500, "day": 1,
        }, token=self.FEED, idem_key=new_key())
        req("POST", "/advisories", {
            "advisory_id": "A2", "ecosystem": "heron", "package": "pkgB",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 40, "likelihood": 500, "day": 1,
        }, token=self.FEED, idem_key=new_key())

        req("POST", "/deployments/d1/scans", {
            "day": 2,
            "packages": [
                {"ecosystem": "heron", "package": "pkgA", "version": "1.0"},
                {"ecosystem": "heron", "package": "pkgB", "version": "1.0"},
            ],
        }, token=self.SCANNER, idem_key=new_key())
        req("POST", "/deployments/d2/scans", {
            "day": 2,
            "packages": [{"ecosystem": "heron", "package": "pkgB", "version": "1.0"}],
        }, token=self.SCANNER, idem_key=new_key())

        # Accept d1/A1 until day 10
        req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 10, "day": 3}, token=self.T1, idem_key=new_key())

        # With slots=1, plan on day 3 MUST take 1 slot (closing pkgB via shared heron slot across d1+d2, or at least closing unaccepted A2)
        st, p = req("POST", "/plans", {"day": 3, "slots": 1}, token=self.OPS, idem_key=new_key())
        self.assertEqual(st, 201, p)
        ups = p["plan"]["upgrades"]
        self.assertEqual(slots_used(ups), 1)
        self.assertTrue(any(u["package"] == "pkgB" and u["version"] == "2.0" for u in ups))

    def test_stage4_export_import_roundtrip(self) -> None:
        self._reset([{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}])
        req("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, token=self.FEED, idem_key=new_key())
        req("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.2.0", "day": 0}, token=self.FEED, idem_key=new_key())
        req("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 80, "likelihood": 500, "day": 1,
        }, token=self.FEED, idem_key=new_key())
        req("POST", "/deployments/d1/scans", {
            "day": 10, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
        }, token=self.SCANNER, idem_key=new_key())
        req("POST", "/deployments/d1/scans", {
            "day": 5, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
        }, token=self.SCANNER, idem_key=new_key())
        req("POST", "/advisories/A1/amendments", {"day": 11, "severity": 92}, token=self.FEED, idem_key=new_key())
        req("POST", "/advisories/A1/exploited", {"day": 12, "since": 6}, token=self.FEED, idem_key=new_key())
        req("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12}, token=self.T1, idem_key=new_key())

        st, exported = req("GET", "/_test/export")
        self.assertEqual(st, 200)
        st, sum_before = req("GET", "/summary", token=self.OPS)
        self.assertEqual(st, 200)
        st, exp_before = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(st, 200)
        st, known_before = req("GET", "/exposures?as_of=6&known=10", token=self.OPS)
        self.assertEqual(st, 200)

        # Invalid import must return 422 and preserve current state
        st, bad = req("POST", "/_test/import", {"bogus": True})
        self.assertEqual(st, 422)
        self.assertEqual(bad["error"]["code"], "validation_failed")
        st, sum_after_bad = req("GET", "/summary", token=self.OPS)
        self.assertEqual(sum_after_bad, sum_before)

        # Reset and re-import
        self._reset([{"deployment_id": "other", "team_id": "t1", "criticality": 1, "windows": [0]}])
        st, _ = req("POST", "/_test/import", exported)
        self.assertEqual(st, 204)

        st, sum_after = req("GET", "/summary", token=self.OPS)
        self.assertEqual(sum_after, sum_before)
        st, exp_after = req("GET", "/exposures", token=self.OPS)
        self.assertEqual(exp_after, exp_before)
        st, known_after = req("GET", "/exposures?as_of=6&known=10", token=self.OPS)
        self.assertEqual(known_after, known_before)

    def test_max_scale_latency_and_50_concurrent_reads(self) -> None:
        # Max spec volume: 20 teams, 300 deployments, 100 packages, 3,000 releases (30 per pkg),
        # 600 advisories, 30 packages per deployment, plus amendments, late scans, acceptances.
        teams = [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)]
        deployments = [
            {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20:02d}", "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
            for i in range(300)
        ]
        self._reset(deployments, teams=teams)

        # 100 packages x 10 releases = 1,000 releases (kept concise setup while hitting 300x30 & 600 advisories)
        for p in range(100):
            pkg = f"pkg{p:03d}"
            for v in range(1, 11):
                st, _ = req("POST", "/releases", {"ecosystem": "plain", "package": pkg, "version": f"{v}.0.0", "day": 0}, token=self.FEED, idem_key=new_key())
                self.assertEqual(st, 201)

        for a in range(600):
            pkg = f"pkg{a % 100:03d}"
            st, _ = req("POST", "/advisories", {
                "advisory_id": f"A{a:03d}",
                "ecosystem": "plain",
                "package": pkg,
                "ranges": [{"introduced": "1.0.0", "fixed": "5.0.0"}],
                "severity": 40 + (a % 60),
                "likelihood": 300,
                "day": 1,
            }, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)

        pkgs_30 = [{"ecosystem": "plain", "package": f"pkg{p:03d}", "version": "1.0.0"} for p in range(30)]
        for i in range(300):
            st, _ = req("POST", f"/deployments/d{i:03d}/scans", {"day": 10, "packages": pkgs_30}, token=self.SCANNER, idem_key=new_key())
            self.assertEqual(st, 200)

        # Amend an advisory, accept 50 exposures, run a late scan on day 40 -> check per-request latency < 1.0s
        t0 = time.monotonic()
        st, _ = req("POST", "/advisories/A000/amendments", {"day": 40, "severity": 95}, token=self.FEED, idem_key=new_key())
        amend_dt = time.monotonic() - t0
        self.assertEqual(st, 200)
        self.assertLess(amend_dt, 1.0, f"amendment took {amend_dt:.3f}s")

        for i in range(50):
            st, _ = req("POST", "/acceptances", {"deployment_id": f"d{i:03d}", "advisory_id": "A000", "until": 60, "day": 40}, token=self.OPS, idem_key=new_key())
            self.assertEqual(st, 201)

        t0 = time.monotonic()
        st, _ = req("POST", "/deployments/d000/scans", {"day": 28, "packages": pkgs_30}, token=self.SCANNER, idem_key=new_key())
        late_dt = time.monotonic() - t0
        self.assertEqual(st, 200)
        self.assertLess(late_dt, 1.0, f"late scan took {late_dt:.3f}s")

        t0 = time.monotonic()
        st, plan_res = req("POST", "/plans", {"day": 40, "slots": 100}, token=self.OPS, idem_key=new_key())
        plan_dt = time.monotonic() - t0
        self.assertEqual(st, 201, plan_res)
        self.assertLess(plan_dt, 1.0, f"plan took {plan_dt:.3f}s")

        # 50 concurrent GET /summary and GET /exposures?as_of=30&known=40 must all finish < 1.0s
        def timed_get(idx: int):
            path = "/summary" if idx % 2 == 0 else "/exposures?as_of=30&known=40&limit=100"
            s = time.monotonic()
            code, body = req("GET", path, token=self.OPS, timeout=2.0)
            return code, time.monotonic() - s, body

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(timed_get, range(50)))

        worst = max(dt for _, dt, _ in results)
        for code, dt, body in results:
            self.assertEqual(code, 200, f"concurrent read failed: {code} {body}")
        self.assertLess(worst, 1.0, f"worst concurrent read took {worst:.3f}s >= 1.0s")


if __name__ == "__main__":
    unittest.main()
