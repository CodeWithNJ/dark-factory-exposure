"""Black-box policy compliance, quarter-loss benchmark, and dense load tests for Stage 3.

Written strictly from stage-1.md, stage-2.md, and stage-3.md specifications
without reading any Stage 3 implementation code.

Run:
    EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest stage-3/tests/test_policy_and_load_s3.py -v
"""

from __future__ import annotations

import concurrent.futures
import itertools
import json
import os
import re
import time
import unittest
import urllib.error
import urllib.request
import uuid
from functools import cmp_to_key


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


def new_key(prefix: str = "p3") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"


# ----------------------------------------------------------------------
# Independent spec version comparators (from stage-1.md & stage-2.md)
# ----------------------------------------------------------------------

_NUM_RE = re.compile(r"^(0|[1-9][0-9]{0,8})$")


def _parse_plain(v: str):
    parts = v.split(".")
    return tuple(int(p) for p in parts)


def _parse_wren(v: str):
    core_pre = v.split("+", 1)[0]
    if "-" in core_pre:
        core, pre = core_pre.split("-", 1)
        pre_ids = [(0, int(p)) if p.isdigit() else (1, p) for p in pre.split(".")]
        return (_parse_plain(core), 0, pre_ids)
    return (_parse_plain(core_pre), 1, [])


def _cmp_wren(a: str, b: str) -> int:
    ca, ha, pa = _parse_wren(a)
    cb, hb, pb = _parse_wren(b)
    if ca != cb:
        return -1 if ca < cb else 1
    if ha != hb:
        return -1 if ha < hb else 1
    for ia, ib in zip(pa, pb):
        if ia[0] != ib[0]:
            return -1 if ia[0] == 1 else 1  # numeric > alphanumeric
        if ia[1] != ib[1]:
            return -1 if ia[1] < ib[1] else 1
    if len(pa) != len(pb):
        return -1 if len(pa) < len(pb) else 1
    return 0


_HERON_RE = re.compile(r"^(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+){0,4})(?:(a|b|rc)([0-9]+)|\.(post|dev)([0-9]+))?$")


def _heron_key(v: str):
    m = _HERON_RE.match(v)
    assert m is not None, f"bad heron {v}"
    epoch = int(m.group(1) or "0")
    rel = [int(x) for x in m.group(2).split(".")]
    rel += [0] * (5 - len(rel))
    if m.group(3):
        kind_rank = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}[m.group(3)]
        num = int(m.group(4))
    elif m.group(5):
        kind_rank = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}[m.group(5)]
        num = int(m.group(6))
    else:
        kind_rank = 4
        num = 0
    return (epoch, tuple(rel), kind_rank, num)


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


def _cmp_crane_part(a: str, b: str) -> int:
    ia, ib = 0, 0
    na, nb = len(a), len(b)
    while ia < na or ib < nb:
        sa = []
        while ia < na and not a[ia].isdigit():
            sa.append(a[ia])
            ia += 1
        sb = []
        while ib < nb and not b[ib].isdigit():
            sb.append(b[ib])
            ib += 1
        la, lb = len(sa), len(sb)
        for idx in range(max(la, lb)):
            ra = _crane_char_rank(sa[idx]) if idx < la else 100
            rb = _crane_char_rank(sb[idx]) if idx < lb else 100
            if ra != rb:
                return -1 if ra < rb else 1
        da_start = ia
        while ia < na and a[ia].isdigit():
            ia += 1
        db_start = ib
        while ib < nb and b[ib].isdigit():
            ib += 1
        va = int(a[da_start:ia]) if ia > da_start else 0
        vb = int(b[db_start:ib]) if ib > db_start else 0
        if va != vb:
            return -1 if va < vb else 1
    return 0


def _split_crane(v: str) -> tuple[int, str, str]:
    if ":" in v:
        ep_s, rest = v.split(":", 1)
        ep = int(ep_s)
    else:
        ep, rest = 0, v
    if "-" in rest:
        up, rev = rest.split("-", 1)
    else:
        up, rev = rest, "0"
    return ep, up, rev


def cmp_ver(eco: str, a: str, b: str) -> int:
    if eco == "plain":
        ka, kb = _parse_plain(a), _parse_plain(b)
        return -1 if ka < kb else (1 if ka > kb else 0)
    if eco == "wren":
        return _cmp_wren(a, b)
    if eco == "heron":
        ka, kb = _heron_key(a), _heron_key(b)
        return -1 if ka < kb else (1 if ka > kb else 0)
    if eco == "crane":
        ea, ua, ra = _split_crane(a)
        eb, ub, rb = _split_crane(b)
        if ea != eb:
            return -1 if ea < eb else 1
        cu = _cmp_crane_part(ua, ub)
        if cu != 0:
            return cu
        return _cmp_crane_part(ra, rb)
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


def canonical_key(eco: str, v: str, known_versions: list[str]) -> str:
    for kv in known_versions:
        if cmp_ver(eco, v, kv) == 0:
            return kv
    return v


def slot_count(upgrades: list[dict], rel_versions_by_pkg: dict[tuple[str, str], list[str]] | None = None) -> int:
    plain_count = 0
    shared: set[tuple[str, str, str]] = set()
    for u in upgrades:
        eco = u["ecosystem"]
        if eco == "plain":
            plain_count += 1
        else:
            ver = u["version"]
            if rel_versions_by_pkg and (eco, u["package"]) in rel_versions_by_pkg:
                ver = canonical_key(eco, ver, rel_versions_by_pkg[(eco, u["package"])])
            shared.add((eco, u["package"], ver))
    return plain_count + len(shared)


# ----------------------------------------------------------------------
# Independent Rule 3 / Rule 4 validator and Stage 3 Starting Policy
# ----------------------------------------------------------------------

def find_release_reqs(
    eco: str,
    pkg: str,
    ver: str,
    releases_by_pkg: dict[tuple[str, str], list[dict]],
) -> list[dict]:
    for r in releases_by_pkg.get((eco, pkg), []):
        if cmp_ver(eco, r["version"], ver) == 0:
            return r.get("requires", [])
    raise AssertionError(f"Release not found for {(eco, pkg, ver)}")


def deployment_rule3_ok(
    dep_packages: dict[tuple[str, str], str],
    dep_upgrades: dict[tuple[str, str], str],
    releases_by_pkg: dict[tuple[str, str], list[dict]],
) -> bool:
    after = dict(dep_packages)
    after.update(dep_upgrades)

    # 1) Every requirement of an upgraded package holds
    for (eco, pkg), new_v in dep_upgrades.items():
        reqs = find_release_reqs(eco, pkg, new_v, releases_by_pkg)
        for req_item in reqs:
            target = (eco, req_item["package"])
            if target not in after:
                return False
            if not in_range(eco, after[target], req_item["range"]):
                return False

    # 2) Every requirement on an upgraded package holds
    for (eco, pkg), cur_v in after.items():
        reqs = find_release_reqs(eco, pkg, cur_v, releases_by_pkg)
        for req_item in reqs:
            target = (eco, req_item["package"])
            if target in dep_upgrades:
                if not in_range(eco, after[target], req_item["range"]):
                    return False

    return True


def verify_plan_rules_3_4(
    day: int,
    slots: int,
    upgrades: list[dict],
    deployments: dict[str, dict],
    releases_by_pkg: dict[tuple[str, str], list[dict]],
    yanked: set[tuple[str, str, str]],
    advisories: dict[str, dict],
    exposures: list[dict],
    frozen: set[str],
    *,
    check_rule4_exhaustive: bool = True,
) -> None:
    seen_dp: set[tuple[str, str, str]] = set()
    by_dep: dict[str, dict[tuple[str, str], str]] = {}
    rel_vers = {k: [r["version"] for r in rs] for k, rs in releases_by_pkg.items()}

    for u in upgrades:
        did = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        ver = u["version"]
        dep = deployments[did]
        assert did not in frozen, f"Frozen deployment {did} upgraded on day {day}"
        assert (day % 7) in dep["windows"], f"Deployment {did} not in window on day {day}"
        assert (eco, pkg) in dep["packages"], f"Deployment {did} does not run {(eco, pkg)}"
        cur_v = dep["packages"][(eco, pkg)]

        # Released, non-yanked, strictly newer
        matched_rel = None
        for r in releases_by_pkg.get((eco, pkg), []):
            if cmp_ver(eco, r["version"], ver) == 0:
                matched_rel = r
                break
        assert matched_rel is not None, f"Upgrade {(eco, pkg, ver)} is not released"
        assert not any(
            ye == eco and yp == pkg and cmp_ver(eco, yv, ver) == 0 for (ye, yp, yv) in yanked
        ), f"Upgrade {(eco, pkg, ver)} is yanked"
        assert cmp_ver(eco, ver, cur_v) > 0, f"Upgrade {ver} not newer than {cur_v}"

        key = (did, eco, pkg)
        assert key not in seen_dp, f"Duplicate upgrade for {key}"
        seen_dp.add(key)
        by_dep.setdefault(did, {})[(eco, pkg)] = matched_rel["version"]

    used_slots = slot_count(upgrades, rel_vers)
    assert used_slots <= slots, f"Used {used_slots} > {slots} slots"

    # Rule 3 requirements check per deployment
    for did, dep_ups in by_dep.items():
        assert deployment_rule3_ok(deployments[did]["packages"], dep_ups, releases_by_pkg), (
            f"Rule 3 requirement check failed for {did}: {dep_ups}"
        )

    if not check_rule4_exhaustive or used_slots >= slots:
        return

    # Rule 4 check: no single deployment has a set S of additional upgrades allowed by Rule 3
    # that closes an open exposure on that deployment.
    open_by_dep: dict[str, list[dict]] = {}
    for e in exposures:
        did = e["deployment_id"]
        eco, pkg = e["ecosystem"], e["package"]
        adv = advisories[e["advisory_id"]]
        already_v = by_dep.get(did, {}).get((eco, pkg))
        if already_v is not None and not is_exposed(eco, already_v, adv["ranges"]):
            continue
        open_by_dep.setdefault(did, []).append(e)

    for did, open_exps in open_by_dep.items():
        if did in frozen or (day % 7) not in deployments[did]["windows"]:
            continue
        dep_pkgs = deployments[did]["packages"]
        existing_ups = by_dep.get(did, {})

        # Candidate newer non-yanked releases per un-upgraded package on did
        cand_pkgs: list[tuple[tuple[str, str], list[str]]] = []
        for (eco, pkg), cur_v in sorted(dep_pkgs.items()):
            if (eco, pkg) in existing_ups:
                continue
            newer = []
            for r in sorted(
                releases_by_pkg.get((eco, pkg), []),
                key=cmp_to_key(lambda a, b, ec=eco: cmp_ver(ec, a["version"], b["version"])),
            ):
                if cmp_ver(eco, r["version"], cur_v) > 0 and not any(
                    ye == eco and yp == pkg and cmp_ver(eco, yv, r["version"]) == 0
                    for (ye, yp, yv) in yanked
                ):
                    newer.append(r["version"])
            if newer:
                cand_pkgs.append(((eco, pkg), newer))

        # Check all non-empty subsets of cand_pkgs up to feasible slot budget
        # (Only used on moderately sized test scenarios)
        for target_exp in open_exps:
            t_key = (target_exp["ecosystem"], target_exp["package"])
            t_adv = advisories[target_exp["advisory_id"]]
            if t_key in existing_ups:
                continue
            t_newer = [
                v for k, vs in cand_pkgs if k == t_key for v in vs
                if not is_exposed(t_key[0], v, t_adv["ranges"])
            ]
            if not t_newer:
                continue
            other_pkgs = [(k, vs) for k, vs in cand_pkgs if k != t_key]
            for tv in t_newer:
                for sz in range(0, min(len(other_pkgs), slots) + 1):
                    for combo in itertools.combinations(other_pkgs, sz):
                        keys = [k for k, _ in combo]
                        for vals in itertools.product(*(vs for _, vs in combo)):
                            add_map = {t_key: tv}
                            add_map.update(dict(zip(keys, vals)))
                            cand_ups = list(upgrades) + [
                                {"deployment_id": did, "ecosystem": k[0], "package": k[1], "version": v}
                                for k, v in add_map.items()
                            ]
                            if slot_count(cand_ups, rel_vers) > slots:
                                continue
                            merged_dep = dict(existing_ups)
                            merged_dep.update(add_map)
                            if deployment_rule3_ok(dep_pkgs, merged_dep, releases_by_pkg):
                                raise AssertionError(
                                    f"Rule 4 violated on day {day}: {did} could add {add_map} "
                                    f"within {slots} slots to close {target_exp['advisory_id']}"
                                )


def stage3_starting_policy(
    day: int,
    slots: int,
    deployments: dict[str, dict],
    releases_by_pkg: dict[tuple[str, str], list[dict]],
    yanked: set[tuple[str, str, str]],
    advisories: dict[str, dict],
    exposures: list[dict],
    frozen: set[str],
) -> list[dict]:
    rel_vers = {k: [r["version"] for r in rs] for k, rs in releases_by_pkg.items()}
    sorted_rels: dict[tuple[str, str], list[str]] = {}
    for k, rs in releases_by_pkg.items():
        eco = k[0]
        vs = sorted(
            [
                r["version"] for r in rs
                if not any(ye == eco and yp == k[1] and cmp_ver(eco, yv, r["version"]) == 0 for (ye, yp, yv) in yanked)
            ],
            key=cmp_to_key(lambda a, b, ec=eco: cmp_ver(ec, a, b)),
        )
        sorted_rels[k] = vs

    def weight(exp: dict) -> int:
        dep = deployments[exp["deployment_id"]]
        adv = advisories[exp["advisory_id"]]
        em = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day) else 1
        om = 5 if day > exp["fix_by"] else 1
        return dep["criticality"] * adv["severity"] * em * om

    ranked = sorted(exposures, key=lambda e: (-weight(e), e["deployment_id"], e["advisory_id"]))
    plan_by_dp: dict[tuple[str, str, str], str] = {}

    def current_upgrades() -> list[dict]:
        return [
            {"deployment_id": did, "ecosystem": eco, "package": pkg, "version": ver}
            for (did, eco, pkg), ver in sorted(plan_by_dp.items())
        ]

    def dep_upgrades_map(did: str) -> dict[tuple[str, str], str]:
        return {(eco, pkg): ver for (d, eco, pkg), ver in plan_by_dp.items() if d == did}

    def is_eligible_open(e: dict) -> bool:
        did = e["deployment_id"]
        if did in frozen or (day % 7) not in deployments[did]["windows"]:
            return False
        eco, pkg = e["ecosystem"], e["package"]
        if (did, eco, pkg) in plan_by_dp:
            return False
        return True

    while True:
        added_single = False
        for e in ranked:
            if not is_eligible_open(e):
                continue
            did, eco, pkg = e["deployment_id"], e["ecosystem"], e["package"]
            cur_v = deployments[did]["packages"][(eco, pkg)]
            adv = advisories[e["advisory_id"]]
            cur_list = current_upgrades()
            dep_ups = dep_upgrades_map(did)
            for rv in sorted_rels.get((eco, pkg), []):
                if cmp_ver(eco, rv, cur_v) <= 0:
                    continue
                if is_exposed(eco, rv, adv["ranges"]):
                    continue
                cand_list = cur_list + [{"deployment_id": did, "ecosystem": eco, "package": pkg, "version": rv}]
                if slot_count(cand_list, rel_vers) > slots:
                    continue
                cand_dep = dict(dep_ups)
                cand_dep[(eco, pkg)] = rv
                if deployment_rule3_ok(deployments[did]["packages"], cand_dep, releases_by_pkg):
                    plan_by_dp[(did, eco, pkg)] = rv
                    added_single = True
                    break
            if added_single:
                break
        if added_single:
            continue

        # Walk added nothing: take first exposure on the list that a set of upgrades of its deployment,
        # which rule 3 allows to be added together, would close; add such a set with fewest upgrades.
        added_set = False
        cur_list = current_upgrades()
        for e in ranked:
            if not is_eligible_open(e):
                continue
            did, t_eco, t_pkg = e["deployment_id"], e["ecosystem"], e["package"]
            dep_pkgs = deployments[did]["packages"]
            dep_ups = dep_upgrades_map(did)
            t_cur = dep_pkgs[(t_eco, t_pkg)]
            t_adv = advisories[e["advisory_id"]]
            t_cands = [
                rv for rv in sorted_rels.get((t_eco, t_pkg), [])
                if cmp_ver(t_eco, rv, t_cur) > 0 and not is_exposed(t_eco, rv, t_adv["ranges"])
            ]
            if not t_cands:
                continue
            other_cands = []
            for (eco, pkg), cur_v in sorted(dep_pkgs.items()):
                if (eco, pkg) == (t_eco, t_pkg) or (eco, pkg) in dep_ups:
                    continue
                vs = [rv for rv in sorted_rels.get((eco, pkg), []) if cmp_ver(eco, rv, cur_v) > 0]
                if vs:
                    other_cands.append(((eco, pkg), vs))

            best_set = None
            for extra_cnt in range(0, len(other_cands) + 1):
                for tv in t_cands:
                    for combo in itertools.combinations(other_cands, extra_cnt):
                        keys = [k for k, _ in combo]
                        for vals in itertools.product(*(vs for _, vs in combo)):
                            add_map = {(t_eco, t_pkg): tv}
                            add_map.update(dict(zip(keys, vals)))
                            cand_list = cur_list + [
                                {"deployment_id": did, "ecosystem": k[0], "package": k[1], "version": v}
                                for k, v in add_map.items()
                            ]
                            if slot_count(cand_list, rel_vers) > slots:
                                continue
                            cand_dep = dict(dep_ups)
                            cand_dep.update(add_map)
                            if deployment_rule3_ok(dep_pkgs, cand_dep, releases_by_pkg):
                                best_set = add_map
                                break
                        if best_set is not None:
                            break
                    if best_set is not None:
                        break
                if best_set is not None:
                    break
            if best_set is not None:
                for k, v in best_set.items():
                    plan_by_dp[(did, k[0], k[1])] = v
                added_set = True
                break
        if not added_set:
            break

    return current_upgrades()


class Stage3PolicyAndLoadTest(unittest.TestCase):
    FEED = "p3-feed"
    SCANNER = "p3-scan"
    OPS = "p3-ops"
    T1 = "p3-t1"

    def test_quarter_loss_against_starting_policy_and_rules_3_4(self) -> None:
        deployments_init = [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [1, 3, 5]},
            {"deployment_id": "d4", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ]
        st, _ = req("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": self.T1}],
            "deployments": deployments_init,
            "feed_token": self.FEED,
            "scanner_token": self.SCANNER,
            "ops_token": self.OPS,
        })
        self.assertEqual(st, 204)

        releases_spec = [
            # wren coordinated stack: api & worker require libz
            ("wren", "libz", "1.0.0", []),
            ("wren", "libz", "1.1.0", []),
            ("wren", "libz", "2.0.0", []),
            ("wren", "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
            ("wren", "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
            ("wren", "worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
            ("wren", "worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]),
            # heron standalone + yanked 2.0
            ("heron", "h1", "1.0", []),
            ("heron", "h1", "2.0", []),
            ("heron", "h1", "2.1", []),
            # crane standalone
            ("crane", "c1", "1.0~rc1", []),
            ("crane", "c1", "1.0", []),
            # plain
            ("plain", "p1", "1.0.0", []),
            ("plain", "p1", "2.0.0", []),
        ]
        releases_by_pkg: dict[tuple[str, str], list[dict]] = {}
        for eco, pkg, ver, reqs in releases_spec:
            st, _ = req(
                "POST",
                "/releases",
                {"ecosystem": eco, "package": pkg, "version": ver, "day": 0, "requires": reqs},
                token=self.FEED,
                idem_key=new_key(),
            )
            self.assertEqual(st, 201)
            releases_by_pkg.setdefault((eco, pkg), []).append({"version": ver, "requires": reqs})

        advs_spec = [
            ("A1", "wren", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], 90),
            ("A2", "heron", "h1", [{"introduced": "1.0", "fixed": "2.0"}], 80),
            ("A3", "crane", "c1", [{"introduced": "1.0~rc1", "fixed": "1.0"}], 75),
            ("A4", "plain", "p1", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 60),
        ]
        for aid, eco, pkg, rngs, sev in advs_spec:
            st, _ = req(
                "POST",
                "/advisories",
                {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": rngs, "severity": sev, "likelihood": 200, "day": 0},
                token=self.FEED,
                idem_key=new_key(),
            )
            self.assertEqual(st, 201)

        init_pkgs = [
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "heron", "package": "h1", "version": "1.0"},
            {"ecosystem": "crane", "package": "c1", "version": "1.0~rc1"},
            {"ecosystem": "plain", "package": "p1", "version": "1.0.0"},
        ]
        for d in deployments_init:
            st, _ = req("POST", f"/deployments/{d['deployment_id']}/scans", {"day": 0, "packages": init_pkgs}, token=self.SCANNER, idem_key=new_key())
            self.assertEqual(st, 200)

        # Yank heron h1 2.0 on day 0; freeze d1 on days 1..2
        st, _ = req("POST", "/yanks", {"ecosystem": "heron", "package": "h1", "version": "2.0", "day": 0}, token=self.FEED, idem_key=new_key())
        self.assertEqual(st, 200)
        st, _ = req("POST", "/freezes", {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}, token=self.T1, idem_key=new_key())
        self.assertEqual(st, 201)

        # Build independent shadow state for Rule 3/4 check + starting policy reference run
        svc_deps = {
            d["deployment_id"]: dict(d, packages={(p["ecosystem"], p["package"]): p["version"] for p in init_pkgs})
            for d in deployments_init
        }
        ref_deps = {
            d["deployment_id"]: dict(d, packages={(p["ecosystem"], p["package"]): p["version"] for p in init_pkgs})
            for d in deployments_init
        }
        advs = {
            aid: {"advisory_id": aid, "ecosystem": eco, "package": pkg, "ranges": rngs, "severity": sev, "exploited_day": None}
            for aid, eco, pkg, rngs, sev in advs_spec
        }
        yanked = {("heron", "h1", "2.0")}
        fix_delta = lambda sev: 7 if sev >= 90 else (30 if sev >= 70 else (90 if sev >= 40 else 180))

        def init_exposures():
            exps = []
            for did in sorted(svc_deps):
                for aid, adv in sorted(advs.items()):
                    cur = svc_deps[did]["packages"][(adv["ecosystem"], adv["package"])]
                    if is_exposed(adv["ecosystem"], cur, adv["ranges"]):
                        exps.append({
                            "deployment_id": did, "advisory_id": aid,
                            "ecosystem": adv["ecosystem"], "package": adv["package"],
                            "version": cur, "opened_day": 0, "fix_by": fix_delta(adv["severity"]),
                        })
            return exps

        svc_exposures = init_exposures()
        ref_exposures = init_exposures()
        svc_loss = 0
        ref_loss = 0

        def apply_day(deps_map, cur_exps, upgrades, day_num):
            by_dep: dict[str, dict[tuple[str, str], str]] = {}
            for u in upgrades:
                deps_map[u["deployment_id"]]["packages"][(u["ecosystem"], u["package"])] = u["version"]
                by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
            new_exps = []
            prev = {(e["deployment_id"], e["advisory_id"]): e for e in cur_exps}
            for did in sorted(deps_map):
                for aid, adv in sorted(advs.items()):
                    cur = deps_map[did]["packages"][(adv["ecosystem"], adv["package"])]
                    if is_exposed(adv["ecosystem"], cur, adv["ranges"]):
                        old = prev.get((did, aid))
                        opened = old["opened_day"] if old else day_num
                        fix_by = old["fix_by"] if old else day_num + fix_delta(adv["severity"])
                        new_exps.append({
                            "deployment_id": did, "advisory_id": aid,
                            "ecosystem": adv["ecosystem"], "package": adv["package"],
                            "version": cur, "opened_day": opened, "fix_by": fix_by,
                        })
            day_loss = 0
            for e in new_exps:
                adv = advs[e["advisory_id"]]
                dep = deps_map[e["deployment_id"]]
                em = 10 if (adv["exploited_day"] is not None and adv["exploited_day"] <= day_num) else 1
                om = 5 if day_num > e["fix_by"] else 1
                day_loss += dep["criticality"] * adv["severity"] * em * om
            return new_exps, day_loss, by_dep

        for day in range(1, 7):
            if day == 2:
                st, _ = req("POST", "/advisories/A2/exploited", {"day": 2}, token=self.FEED, idem_key=new_key())
                self.assertEqual(st, 200)
                advs["A2"]["exploited_day"] = 2

            frozen = {"d1"} if day in (1, 2) else set()
            slots = 3 if day >= 3 else 2

            st, pl = req("POST", "/plans", {"day": day, "slots": slots}, token=self.OPS, idem_key=new_key())
            self.assertEqual(st, 201)
            ups = pl["plan"]["upgrades"]

            verify_plan_rules_3_4(
                day, slots, ups, svc_deps, releases_by_pkg, yanked, advs, svc_exposures, frozen,
                check_rule4_exhaustive=True,
            )
            svc_exposures, d_loss, by_dep = apply_day(svc_deps, svc_exposures, ups, day)
            svc_loss += d_loss

            # Apply upgrades to service via scans on day
            for did in by_dep:
                plist = [
                    {"ecosystem": eco, "package": pkg, "version": ver}
                    for (eco, pkg), ver in sorted(svc_deps[did]["packages"].items())
                ]
                st, _ = req("POST", f"/deployments/{did}/scans", {"day": day, "packages": plist}, token=self.SCANNER, idem_key=new_key())
                self.assertEqual(st, 200)

            ref_ups = stage3_starting_policy(day, slots, ref_deps, releases_by_pkg, yanked, advs, ref_exposures, frozen)
            ref_exposures, r_loss, _ = apply_day(ref_deps, ref_exposures, ref_ups, day)
            ref_loss += r_loss

        self.assertLessEqual(
            svc_loss,
            ref_loss,
            f"Service quarter loss ({svc_loss}) exceeded Stage 3 starting policy loss ({ref_loss})",
        )

    def test_dense_load_with_requires_and_as_of_under_1s(self) -> None:
        # Section 2 max scale: 20 teams, 300 deployments, 100 packages, 3000 releases (with requires),
        # 600 advisories, 30 pkgs/deployment, multi-day history up to day 179.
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

        # 30 releases per package = 3000 releases; odd indices require another pkg in same ecosystem
        def ver_str(eco: str, j: int) -> str:
            if eco == "plain":
                return f"1.{j}.0"
            if eco == "wren":
                return f"1.{j}.0-rc.1" if j % 2 else f"1.{j}.0"
            if eco == "heron":
                return f"1.{j}" if j % 2 else f"1.{j}.post1"
            return f"1.{j}-1" if j % 2 else f"1.{j}+dfsg"

        rel_items = []
        for idx, (eco, pkg) in enumerate(pkg_defs):
            # Pair within same ecosystem (idx % 4)
            dep_idx = (idx + 4) % 100
            dep_pkg = pkg_defs[dep_idx][1]
            for j in range(1, 31):
                v = ver_str(eco, j)
                reqs = []
                if idx != dep_idx:
                    reqs = [{"package": dep_pkg, "range": {"introduced": ver_str(eco, 1), "fixed": ver_str(eco, 30)}}]
                rel_items.append((eco, pkg, v, reqs))

        def rel_job(args):
            eco, pkg, v, reqs = args
            return req("POST", "/releases", {"ecosystem": eco, "package": pkg, "version": v, "day": 0, "requires": reqs}, token=self.FEED, idem_key=new_key(), timeout=10.0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for s, b in pool.map(rel_job, rel_items):
                self.assertEqual(s, 201, f"dense release failed: {s} {b}")

        def adv_job(idx: int):
            eco, pkg = pkg_defs[idx % 100]
            return req("POST", "/advisories", {
                "advisory_id": f"ADV-{idx:04d}",
                "ecosystem": eco,
                "package": pkg,
                "ranges": [{"introduced": ver_str(eco, 1), "fixed": ver_str(eco, 25)}],
                "severity": 50 + (idx % 50),
                "likelihood": 100,
                "day": 10,
            }, token=self.FEED, idem_key=new_key(), timeout=10.0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for s, b in pool.map(adv_job, range(600)):
                self.assertEqual(s, 201, f"dense adv failed: {s} {b}")

        def scan_job(args):
            i, day_num, ver_j = args
            did = f"d{i:03d}"
            start = (i * 7) % 100
            plist = [
                {"ecosystem": pkg_defs[(start + k) % 100][0], "package": pkg_defs[(start + k) % 100][1], "version": ver_str(pkg_defs[(start + k) % 100][0], ver_j)}
                for k in range(30)
            ]
            return req("POST", f"/deployments/{did}/scans", {"day": day_num, "packages": plist}, token=self.SCANNER, idem_key=new_key(), timeout=10.0)

        # Day 20 scans (300 deployments x 30 pkgs), then Day 179 scans on subset to create historical timeline
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for s, b in pool.map(scan_job, [(i, 20, 5) for i in range(300)]):
                self.assertEqual(s, 200, f"dense scan d20 failed: {s} {b}")
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for s, b in pool.map(scan_job, [(i, 179, 28) for i in range(100)]):
                self.assertEqual(s, 200, f"dense scan d179 failed: {s} {b}")

        # Measure POST /plans (slots=50) on day 179
        t0 = time.monotonic()
        st, pl = req("POST", "/plans", {"day": 179, "slots": 50}, token=self.OPS, idem_key=new_key(), timeout=5.0)
        plan_dt = time.monotonic() - t0
        self.assertEqual(st, 201)
        self.assertLess(plan_dt, 1.0, f"POST /plans took {plan_dt:.3f}s (>= 1.0s)")
        self.assertLessEqual(slot_count(pl["plan"]["upgrades"]), 50)

        # Measure 50 concurrent reads across current and historical as_of endpoints
        def read_job(i: int):
            t_start = time.monotonic()
            m = i % 5
            if m == 0:
                path = "/summary"
            elif m == 1:
                path = "/exposures?limit=50"
            elif m == 2:
                path = "/summary?as_of=50"
            elif m == 3:
                path = "/exposures?as_of=50&limit=50"
            else:
                path = f"/deployments/d{i % 300:03d}?as_of=50"
            s, b = req("GET", path, token=self.OPS, timeout=5.0)
            return path, s, b, time.monotonic() - t_start

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            reads = list(pool.map(read_job, range(50)))
        for path, s, b, dt in reads:
            self.assertEqual(s, 200, f"dense concurrent read {path} failed: {s} {b}")
            self.assertLess(dt, 1.0, f"concurrent read {path} took {dt:.3f}s (>= 1.0s)")


if __name__ == "__main__":
    unittest.main(verbosity=2)
