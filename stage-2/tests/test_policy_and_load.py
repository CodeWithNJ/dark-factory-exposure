"""Black-box policy compliance, quarter-loss vs reference, and dense-load tests for Stage 2.

Run:
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest stage-2/tests/test_policy_and_load.py
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import random
import re
import time
import unittest
import urllib.error
import urllib.request
import uuid
from functools import cmp_to_key


BASE_URL = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:8080").rstrip("/")


def req(method: str, path: str, body: object = None, *, token: str | None = None, idem_key: str | None = None, timeout: float = 10.0):
    url = f"{BASE_URL}{path}"
    hdrs: dict[str, str] = {}
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if idem_key is not None:
        hdrs["Idempotency-Key"] = idem_key
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, json.loads(raw.decode("utf-8")) if raw else None


def new_key(prefix: str = "p") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


# ----------------------------------------------------------------------
# Independent Spec-Only Version Comparators (plain, wren, heron, crane)
# ----------------------------------------------------------------------

_NUM_RE = re.compile(r"^(?:0|[1-9][0-9]{0,8})$")
_WREN_ID_RE = re.compile(r"^[0-9A-Za-z-]+$")
_HERON_SUFFIX_RE = re.compile(r"^(?:(a|b|rc)(0|[1-9][0-9]{0,8})|\.(post|dev)(0|[1-9][0-9]{0,8}))$")
_CRANE_PART_RE = re.compile(r"^[0-9A-Za-z.+~]+$")


def _parse_wren(v: str):
    main = v
    build = None
    if "+" in main:
        main, build = main.split("+", 1)
    pre = None
    if "-" in main:
        main, pre = main.split("-", 1)
    parts = main.split(".")
    nums = tuple(int(x) for x in parts)
    pre_ids = None
    if pre is not None:
        pre_ids = []
        for ident in pre.split("."):
            if ident.isdigit():
                pre_ids.append((1, int(ident)))  # numeric > alphanumeric in Stage 2 wren!
            else:
                pre_ids.append((0, ident))
        pre_ids = tuple(pre_ids)
    return (nums, pre_ids)


def _cmp_wren(a: str, b: str) -> int:
    na, pa = _parse_wren(a)
    nb, pb = _parse_wren(b)
    if na != nb:
        return -1 if na < nb else 1
    if pa is None and pb is None:
        return 0
    if pa is None:
        return 1
    if pb is None:
        return -1
    for ia, ib in zip(pa, pb):
        if ia != ib:
            if ia[0] != ib[0]:
                return -1 if ia[0] < ib[0] else 1
            return -1 if ia[1] < ib[1] else 1
    if len(pa) != len(pb):
        return -1 if len(pa) < len(pb) else 1
    return 0


def _parse_heron(v: str):
    s = v
    epoch = 0
    if "!" in s:
        ep, s = s.split("!", 1)
        epoch = int(ep)
    # Find suffix
    m = re.match(r"^(\d+(?:\.\d+){0,4})(.*)$", s)
    assert m, f"bad heron {v}"
    rel = [int(x) for x in m.group(1).split(".")]
    while len(rel) < 5:
        rel.append(0)
    suf = m.group(2)
    rank_map = {".dev": 0, "a": 1, "b": 2, "rc": 3, "": 4, ".post": 5}
    if suf == "":
        suf_key = (4, 0)
    else:
        sm = _HERON_SUFFIX_RE.match(suf)
        assert sm, f"bad heron suffix {v}"
        if sm.group(1):
            suf_key = (rank_map[sm.group(1)], int(sm.group(2)))
        else:
            suf_key = (rank_map["." + sm.group(3)], int(sm.group(4)))
    return (epoch, tuple(rel), suf_key)


def _cmp_heron(a: str, b: str) -> int:
    pa, pb = _parse_heron(a), _parse_heron(b)
    return -1 if pa < pb else (1 if pa > pb else 0)


def _crane_runs(part: str):
    runs = []
    i = 0
    n = len(part)
    while i < n:
        j = i
        while j < n and not part[j].isdigit():
            j += 1
        runs.append(part[i:j])
        k = j
        while k < n and part[k].isdigit():
            k += 1
        runs.append(int(part[j:k]) if k > j else 0)
        i = k
    return runs


def _crane_char_rank(ch: str) -> int:
    if ch == "~":
        return 0
    if ch.isalpha():
        return 200 + ord(ch)
    if ch == ".":
        return 1000
    if ch == "+":
        return 1001
    raise ValueError(ch)


def _cmp_crane_nondigit(a: str, b: str) -> int:
    for i in range(max(len(a), len(b))):
        ra = _crane_char_rank(a[i]) if i < len(a) else 1
        rb = _crane_char_rank(b[i]) if i < len(b) else 1
        if ra != rb:
            return -1 if ra < rb else 1
    return 0


def _cmp_crane_part(a: str, b: str) -> int:
    ra, rb = _crane_runs(a), _crane_runs(b)
    m = max(len(ra), len(rb))
    for i in range(m):
        if i % 2 == 0:
            sa = ra[i] if i < len(ra) else ""
            sb = rb[i] if i < len(rb) else ""
            c = _cmp_crane_nondigit(sa, sb)
            if c != 0:
                return c
        else:
            na = ra[i] if i < len(ra) else 0
            nb = rb[i] if i < len(rb) else 0
            if na != nb:
                return -1 if na < nb else 1
    return 0


def _parse_crane(v: str):
    s = v
    epoch = 0
    if ":" in s:
        ep, s = s.split(":", 1)
        epoch = int(ep)
    if "-" in s:
        up, rev = s.split("-", 1)
    else:
        up, rev = s, "0"
    return epoch, up, rev


def _cmp_crane(a: str, b: str) -> int:
    ea, ua, ra = _parse_crane(a)
    eb, ub, rb = _parse_crane(b)
    if ea != eb:
        return -1 if ea < eb else 1
    cu = _cmp_crane_part(ua, ub)
    if cu != 0:
        return cu
    return _cmp_crane_part(ra, rb)


def cmp_ver(eco: str, a: str, b: str) -> int:
    if eco == "plain":
        ta = tuple(int(x) for x in a.split("."))
        tb = tuple(int(x) for x in b.split("."))
        return -1 if ta < tb else (1 if ta > tb else 0)
    if eco == "wren":
        return _cmp_wren(a, b)
    if eco == "heron":
        return _cmp_heron(a, b)
    if eco == "crane":
        return _cmp_crane(a, b)
    raise ValueError(eco)


def in_range(eco: str, v: str, rng: dict) -> bool:
    intro = rng["introduced"]
    fixed = rng["fixed"]
    if intro is not None and cmp_ver(eco, v, intro) < 0:
        return False
    if fixed is not None and cmp_ver(eco, v, fixed) >= 0:
        return False
    return True


def is_exposed(eco: str, v: str, ranges: list[dict]) -> bool:
    return any(in_range(eco, v, r) for r in ranges)


def slot_count(upgrades: list[dict]) -> int:
    keys = set()
    for u in upgrades:
        if u["ecosystem"] == "plain":
            keys.add(("plain", u["deployment_id"], u["package"], u["version"]))
        else:
            keys.add((u["ecosystem"], u["package"], u["version"]))
    return len(keys)


def reference_plan(
    day: int,
    slots: int,
    deployments: dict[str, dict],
    releases: dict[tuple[str, str], list[str]],
    yanked: set[tuple[str, str, str]],
    advisories: dict[str, dict],
    exposures: list[dict],
    frozen_on_day: set[str],
) -> list[dict]:
    """Exact implementation of Stage 2 'A starting policy'."""
    candidates = []
    for exp in exposures:
        did = exp["deployment_id"]
        if did in frozen_on_day:
            continue
        dep = deployments[did]
        if (day % 7) not in dep["windows"]:
            continue
        eco = exp["ecosystem"]
        pkg = exp["package"]
        cur_v = exp["version"]
        adv = advisories[exp["advisory_id"]]
        # Find oldest released, non-yanked version > cur_v that closes this advisory
        rels = sorted(releases.get((eco, pkg), []), key=cmp_to_key(lambda x, y: cmp_ver(eco, x, y)))
        best_fix = None
        for rv in rels:
            if (eco, pkg, rv) in yanked:
                continue
            if cmp_ver(eco, rv, cur_v) > 0 and not is_exposed(eco, rv, adv["ranges"]):
                best_fix = rv
                break
        if best_fix is None:
            continue
        exp_mult = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        ov_mult = 5 if day > exp["fix_by"] else 1
        weight = dep["criticality"] * adv["severity"] * exp_mult * ov_mult
        candidates.append(((-weight, did, exp["advisory_id"]), exp, best_fix))

    candidates.sort(key=lambda x: x[0])
    chosen: list[dict] = []
    seen_dep_pkg: set[tuple[str, str, str]] = set()
    used_groups: set[tuple] = set()

    for _, exp, fix_v in candidates:
        did = exp["deployment_id"]
        eco = exp["ecosystem"]
        pkg = exp["package"]
        if (did, eco, pkg) in seen_dep_pkg:
            continue
        grp = ("plain", did, pkg, fix_v) if eco == "plain" else (eco, pkg, fix_v)
        new_slots = len(used_groups) + (0 if grp in used_groups else 1)
        if new_slots <= slots:
            seen_dep_pkg.add((did, eco, pkg))
            used_groups.add(grp)
            chosen.append({"deployment_id": did, "ecosystem": eco, "package": pkg, "version": fix_v})
    return chosen


class PolicyAndLoadTest(unittest.TestCase):
    FEED = "pol-feed"
    SCANNER = "pol-scan"
    OPS = "pol-ops"
    T1 = "pol-t1"

    def test_multi_day_quarter_loss_not_worse_than_reference_and_rules_3_4(self) -> None:
        deployments_init = [
            {"deployment_id": f"d{i}", "team_id": "t1", "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6] if i % 2 == 0 else [0, 2, 4, 6]}
            for i in range(1, 13)
        ]
        st, _ = req("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": self.T1}],
            "deployments": deployments_init,
            "feed_token": self.FEED,
            "scanner_token": self.SCANNER,
            "ops_token": self.OPS,
        })
        self.assertEqual(st, 204)

        # Releases across plain, heron, wren, crane
        pkgs = [
            ("heron", "h1", ["1.0", "1.1", "2.0", "2.1"]),
            ("wren", "w1", ["1.0.0", "1.1.0", "2.0.0"]),
            ("crane", "c1", ["1.0~rc1", "1.0", "1.1-1"]),
            ("plain", "p1", ["1.0.0", "1.1.0", "2.0.0"]),
        ]
        releases: dict[tuple[str, str], list[str]] = {}
        for eco, pkg, vers in pkgs:
            releases[(eco, pkg)] = list(vers)
            for v in vers:
                st, _ = req("POST", "/releases", {"ecosystem": eco, "package": pkg, "version": v, "day": 0}, token=self.FEED, idem_key=new_key())
                self.assertEqual(st, 201)

        advs_spec = [
            ("A1", "heron", "h1", [{"introduced": "1.0", "fixed": "2.0"}], 90, 500),
            ("A2", "heron", "h1", [{"introduced": "2.0", "fixed": "2.1"}], 75, 400),
            ("A3", "wren", "w1", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 85, 600),
            ("A4", "crane", "c1", [{"introduced": "1.0~rc1", "fixed": "1.1-1"}], 95, 700),
            ("A5", "plain", "p1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 60, 200),
        ]
        for aid, eco, pkg, rngs, sev, lik in advs_spec:
            st, _ = req("POST", "/advisories", {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": rngs, "severity": sev, "likelihood": lik, "day": 0}, token=self.FEED, idem_key=new_key())
            self.assertEqual(st, 201)

        # Initial scans on day 0
        for i in range(1, 13):
            did = f"d{i}"
            scan_pkgs = [
                {"ecosystem": "heron", "package": "h1", "version": "1.0"},
                {"ecosystem": "wren", "package": "w1", "version": "1.0.0"},
                {"ecosystem": "crane", "package": "c1", "version": "1.0~rc1"},
                {"ecosystem": "plain", "package": "p1", "version": "1.0.0"},
            ]
            st, _ = req("POST", f"/deployments/{did}/scans", {"day": 0, "packages": scan_pkgs}, token=self.SCANNER, idem_key=new_key())
            self.assertEqual(st, 200)

        # Freeze d1 and d2 on day 1..2; yank heron h1 2.0 on day 1 (before day 1 plan)
        req("POST", "/freezes", {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}, token=self.T1, idem_key=new_key())
        req("POST", "/freezes", {"deployment_id": "d2", "from": 1, "until": 2, "day": 0}, token=self.T1, idem_key=new_key())
        req("POST", "/yanks", {"ecosystem": "heron", "package": "h1", "version": "2.0", "day": 1}, token=self.FEED, idem_key=new_key())

        # Run service quarter days 1..6 with slots=2 per day, carrying out returned upgrades via scans
        svc_loss = 0
        for day in range(1, 7):
            if day == 2:
                st, _ = req("POST", "/advisories/A3/exploited", {"day": 2}, token=self.FEED, idem_key=new_key())
                self.assertEqual(st, 200)
            st, pl = req("POST", "/plans", {"day": day, "slots": 2}, token=self.OPS, idem_key=new_key())
            self.assertEqual(st, 201)
            ups = pl["plan"]["upgrades"]
            # Check Rules 3 & 4
            self.assertLessEqual(slot_count(ups), 2)
            seen_dp = set()
            for u in ups:
                dp = (u["deployment_id"], u["ecosystem"], u["package"])
                self.assertNotIn(dp, seen_dp)
                seen_dp.add(dp)
                if day in (1, 2):
                    self.assertNotIn(u["deployment_id"], ("d1", "d2"))
                self.assertNotEqual((u["ecosystem"], u["package"], u["version"]), ("heron", "h1", "2.0"))

            # Apply upgrades via scanner on that day
            by_dep: dict[str, dict[tuple[str, str], str]] = {}
            for u in ups:
                did = u["deployment_id"]
                if did not in by_dep:
                    _, dinfo = req("GET", f"/deployments/{did}", token=self.OPS)
                    by_dep[did] = {(p["ecosystem"], p["package"]): p["version"] for p in dinfo["deployment"]["packages"]}
                cur = by_dep[did][(u["ecosystem"], u["package"])]
                self.assertGreater(cmp_ver(u["ecosystem"], u["version"], cur), 0)
                by_dep[did][(u["ecosystem"], u["package"])] = u["version"]
            for did, pmap in by_dep.items():
                st, _ = req("POST", f"/deployments/{did}/scans", {
                    "day": day,
                    "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in pmap.items()],
                }, token=self.SCANNER, idem_key=new_key())
                self.assertEqual(st, 200)

            # Also advance day if no scans ran so summary is on `day`
            _, summ = req("GET", "/summary", token=self.OPS)
            self.assertEqual(summ["day"], day)
            svc_loss += summ["risk"]

        # Now compute exact reference loss from identical day-0 state (via local reference simulator)
        ref_deps = {d["deployment_id"]: dict(d, packages={
            ("heron", "h1"): "1.0", ("wren", "w1"): "1.0.0", ("crane", "c1"): "1.0~rc1", ("plain", "p1"): "1.0.0"
        }) for d in deployments_init}
        ref_advs = {
            aid: {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": rngs, "severity": sev, "exploited_day": (2 if aid == "A3" else None)}
            for aid, eco, pkg, rngs, sev, _ in advs_spec
        }
        ref_yanked = {("heron", "h1", "2.0")}
        fix_delta = lambda sev: 7 if sev >= 90 else (30 if sev >= 70 else (90 if sev >= 40 else 180))
        ref_exposures = []
        for did in sorted(ref_deps):
            for aid, adv in sorted(ref_advs.items()):
                cur = ref_deps[did]["packages"][(adv["ecosystem"], adv["package"])]
                if is_exposed(adv["ecosystem"], cur, adv["ranges"]):
                    ref_exposures.append({
                        "deployment_id": did,
                        "advisory_id": aid,
                        "ecosystem": adv["ecosystem"],
                        "package": adv["package"],
                        "version": cur,
                        "opened_day": 0,
                        "fix_by": 0 + fix_delta(adv["severity"]),
                    })

        ref_loss = 0
        for day in range(1, 7):
            frozen = {"d1", "d2"} if day in (1, 2) else set()
            ups = reference_plan(day, 2, ref_deps, releases, ref_yanked, ref_advs, ref_exposures, frozen)
            for u in ups:
                ref_deps[u["deployment_id"]]["packages"][(u["ecosystem"], u["package"])] = u["version"]
            # Recompute exposures
            new_exps = []
            prev = {(e["deployment_id"], e["advisory_id"]): e for e in ref_exposures}
            for did in sorted(ref_deps):
                for aid, adv in sorted(ref_advs.items()):
                    cur = ref_deps[did]["packages"][(adv["ecosystem"], adv["package"])]
                    if is_exposed(adv["ecosystem"], cur, adv["ranges"]):
                        old = prev.get((did, aid))
                        opened = old["opened_day"] if old else day
                        fix_by = old["fix_by"] if old else day + fix_delta(adv["severity"])
                        new_exps.append({
                            "deployment_id": did, "advisory_id": aid,
                            "ecosystem": adv["ecosystem"], "package": adv["package"],
                            "version": cur, "opened_day": opened, "fix_by": fix_by,
                        })
            ref_exposures = new_exps
            for e in ref_exposures:
                adv = ref_advs[e["advisory_id"]]
                dep = ref_deps[e["deployment_id"]]
                em = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
                om = 5 if day > e["fix_by"] else 1
                ref_loss += dep["criticality"] * adv["severity"] * em * om

        self.assertLessEqual(
            svc_loss,
            ref_loss,
            f"Service quarter loss ({svc_loss}) exceeded reference policy loss ({ref_loss})",
        )

    def test_dense_load_and_concurrency_under_1s(self) -> None:
        # 20 teams, 300 deployments, 100 packages, 3000 releases (30/pkg), 600 advisories, 30 pkgs/deployment
        teams = [{"team_id": f"t{i:02d}", "token": f"tok-t{i:02d}"} for i in range(20)]
        deployments = [
            {
                "deployment_id": f"d{i:03d}",
                "team_id": f"t{i % 20:02d}",
                "criticality": (i % 5) + 1,
                "windows": [0, 1, 2, 3, 4, 5, 6],
            }
            for i in range(300)
        ]
        st, _ = req("POST", "/_test/reset", {
            "teams": teams,
            "deployments": deployments,
            "feed_token": self.FEED,
            "scanner_token": self.SCANNER,
            "ops_token": self.OPS,
        }, timeout=10.0)
        self.assertEqual(st, 204)

        ecos = ["plain", "wren", "heron", "crane"]
        pkg_defs = [(ecos[i % 4], f"pkg-{i:03d}") for i in range(100)]
        # 30 releases per package = 3000 releases (use concurrent workers to seed quickly)
        def rel_job(args):
            eco, pkg, v = args
            return req("POST", "/releases", {"ecosystem": eco, "package": pkg, "version": v, "day": 0}, token=self.FEED, idem_key=new_key(), timeout=10.0)

        rel_items = []
        for eco, pkg in pkg_defs:
            for j in range(1, 31):
                if eco == "plain":
                    v = f"1.{j}.0"
                elif eco == "wren":
                    v = f"1.{j}.0-rc.1" if j % 2 else f"1.{j}.0"
                elif eco == "heron":
                    v = f"1.{j}" if j % 2 else f"1.{j}.post1"
                else:
                    v = f"1.{j}-1" if j % 2 else f"1.{j}+dfsg"
                rel_items.append((eco, pkg, v))

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            res = list(pool.map(rel_job, rel_items))
        for s, b in res:
            self.assertEqual(s, 201, f"dense release failed: {s} {b}")

        # 600 advisories (6 per package)
        def adv_job(idx: int):
            eco, pkg = pkg_defs[idx % 100]
            intro = "1.1.0" if eco in ("plain", "wren") else ("1.1" if eco == "heron" else "1.1-1")
            if eco == "wren":
                intro = "1.1.0-rc.1"
            fixed = "1.25.0" if eco in ("plain", "wren") else ("1.25" if eco == "heron" else "1.25-1")
            if eco == "wren":
                fixed = "1.25.0-rc.1"
            return req("POST", "/advisories", {
                "advisory_id": f"ADV-{idx:04d}",
                "ecosystem": eco,
                "package": pkg,
                "ranges": [{"introduced": intro, "fixed": fixed}],
                "severity": 50 + (idx % 50),
                "likelihood": 100,
                "day": 0,
            }, token=self.FEED, idem_key=new_key(), timeout=10.0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            res = list(pool.map(adv_job, range(600)))
        for s, b in res:
            self.assertEqual(s, 201, f"dense adv failed: {s} {b}")

        # 300 deployments x 30 packages each
        def scan_job(i: int):
            did = f"d{i:03d}"
            start = (i * 7) % 100
            plist = []
            for k in range(30):
                eco, pkg = pkg_defs[(start + k) % 100]
                v = "1.5.0-rc.1" if eco == "wren" else ("1.5.0" if eco == "plain" else ("1.5" if eco == "heron" else "1.5-1"))
                plist.append({"ecosystem": eco, "package": pkg, "version": v})
            return req("POST", f"/deployments/{did}/scans", {"day": 1, "packages": plist}, token=self.SCANNER, idem_key=new_key(), timeout=10.0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            res = list(pool.map(scan_job, range(300)))
        for s, b in res:
            self.assertEqual(s, 200, f"dense scan failed: {s} {b}")

        # Measure POST /plans (slots=50)
        t0 = time.monotonic()
        st, pl = req("POST", "/plans", {"day": 1, "slots": 50}, token=self.OPS, idem_key=new_key(), timeout=5.0)
        plan_dt = time.monotonic() - t0
        self.assertEqual(st, 201)
        self.assertLess(plan_dt, 1.0, f"POST /plans took {plan_dt:.3f}s (>= 1.0s)")
        self.assertLessEqual(slot_count(pl["plan"]["upgrades"]), 50)

        # Measure 50 concurrent GET /summary and GET /exposures?limit=50
        def read_job(i: int):
            t_start = time.monotonic()
            path = "/summary" if i % 2 == 0 else "/exposures?limit=50"
            s, b = req("GET", path, token=self.OPS, timeout=5.0)
            return s, b, time.monotonic() - t_start

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            reads = list(pool.map(read_job, range(50)))
        for s, b, dt in reads:
            self.assertEqual(s, 200, f"dense concurrent read failed: {s} {b}")
            self.assertLess(dt, 1.0, f"concurrent read took {dt:.3f}s (>= 1.0s)")


if __name__ == "__main__":
    unittest.main(verbosity=2)
