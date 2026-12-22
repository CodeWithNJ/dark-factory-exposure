"""Independent Stage 4 simulator, rule validator, and literal starting policy."""
from bisect import bisect_right, insort
from collections import defaultdict
from functools import lru_cache
import random
import re
import time

ECOSYSTEMS = ("plain", "wren", "heron", "crane")

_NUM = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN_RE = re.compile(rf"^({_NUM})\.({_NUM})\.({_NUM})\Z")
_IDENT = r"[0-9A-Za-z-]+"
_WREN_RE = re.compile(
    rf"^({_NUM})\.({_NUM})\.({_NUM})"
    rf"(?:-({_IDENT}(?:\.{_IDENT})*))?"
    rf"(?:\+({_IDENT}(?:\.{_IDENT})*))?\Z"
)
_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_NUM_RE = re.compile(rf"^{_NUM}\Z")
_HERON_RE = re.compile(
    rf"^(?:({_NUM})!)?({_NUM}(?:\.{_NUM}){{0,4}})(?:(a|b|rc|\.post|\.dev)({_NUM}))?\Z"
)
_HERON_SUF = {".dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, ".post": 5}
_CRANE_RE = re.compile(
    rf"^(?:({_NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z"
)
_CRANE_CHAR = {c: ord(c) for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"}
_CRANE_CHAR["~"] = 0
_CRANE_CHAR["."] = 200
_CRANE_CHAR["+"] = 201
_EMPTY_RUN = ((1,), 0)
_INF = 10 ** 12


def _parse_crane_part(part):
    runs = []
    i = 0
    n = len(part)
    while i < n:
        j = i
        while j < n and not ("0" <= part[j] <= "9"):
            j += 1
        nd = tuple(_CRANE_CHAR[c] for c in part[i:j]) + (1,)
        i = j
        while j < n and "0" <= part[j] <= "9":
            j += 1
        if j - i > 9:
            raise ValueError(f"crane digit run too long: {part}")
        dig = int(part[i:j]) if j > i else 0
        runs.append((nd, dig))
        i = j
    while runs and runs[-1] == _EMPTY_RUN:
        runs.pop()
    return tuple(runs)


def _cmp_runs(a, b):
    la, lb = len(a), len(b)
    for i in range(max(la, lb)):
        ra = a[i] if i < la else _EMPTY_RUN
        rb = b[i] if i < lb else _EMPTY_RUN
        if ra != rb:
            return -1 if ra < rb else 1
    return 0


class CraneKey:
    __slots__ = ("epoch", "up", "rev", "_h")

    def __init__(self, epoch, up, rev):
        self.epoch = epoch
        self.up = up
        self.rev = rev
        self._h = hash((epoch, up, rev))

    def __hash__(self):
        return self._h

    def __eq__(self, other):
        return (isinstance(other, CraneKey) and self.epoch == other.epoch
                and self.up == other.up and self.rev == other.rev)

    def __lt__(self, other):
        if self.epoch != other.epoch:
            return self.epoch < other.epoch
        c = _cmp_runs(self.up, other.up)
        if c != 0:
            return c < 0
        return _cmp_runs(self.rev, other.rev) < 0

    def __le__(self, other):
        return self == other or self < other

    def __gt__(self, other):
        return other < self

    def __ge__(self, other):
        return other <= self


@lru_cache(65536)
def version_key(ecosystem, v):
    if ecosystem not in ECOSYSTEMS or not isinstance(v, str) or not (1 <= len(v) <= 64):
        raise ValueError(f"invalid version {ecosystem!r} {v!r}")
    if ecosystem == "plain":
        m = _PLAIN_RE.fullmatch(v)
        if not m:
            raise ValueError(f"invalid plain version {v!r}")
        return int(m.group(1)), int(m.group(2)), int(m.group(3))
    if ecosystem == "wren":
        m = _WREN_RE.fullmatch(v)
        if not m:
            raise ValueError(f"invalid wren version {v!r}")
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        pre = m.group(4)
        if pre is None:
            return major, minor, patch, 1, ()
        parts = []
        for ident in pre.split("."):
            if _DIGITS_RE.fullmatch(ident):
                if not _NUM_RE.fullmatch(ident):
                    raise ValueError(f"invalid wren pre-release number {v!r}")
                parts.append((1, int(ident)))
            else:
                parts.append((0, ident))
        return major, minor, patch, 0, tuple(parts)
    if ecosystem == "heron":
        m = _HERON_RE.fullmatch(v)
        if not m:
            raise ValueError(f"invalid heron version {v!r}")
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        rel = [int(x) for x in m.group(2).split(".")]
        rel.extend([0] * (5 - len(rel)))
        return epoch, tuple(rel), _HERON_SUF[m.group(3)], int(m.group(4)) if m.group(4) is not None else 0
    m = _CRANE_RE.fullmatch(v)
    if not m:
        raise ValueError(f"invalid crane version {v!r}")
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    up = _parse_crane_part(m.group(2))
    rev = _parse_crane_part(m.group(3) if m.group(3) is not None else "0")
    return CraneKey(epoch, up, rev)


def in_range(eco, vk, r, ver_key=version_key):
    lo_ok = r["introduced"] is None or ver_key(eco, r["introduced"]) <= vk
    hi_ok = r["fixed"] is None or vk < ver_key(eco, r["fixed"])
    return lo_ok and hi_ok


def in_ranges(eco, vk, ranges, ver_key=version_key):
    for r in ranges:
        if in_range(eco, vk, r, ver_key):
            return True
    return False


def deadline_days(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def is_accepted_on(e, day):
    au = e.get("accepted_until")
    return au is not None and au >= day


def exposure_weight(e, deployments, advisories, day=None):
    if day is not None and is_accepted_on(e, day):
        return 0
    if e.get("accepted_until") is not None and day is None:
        return 0
    return (
        deployments[e["deployment_id"]]["criticality"]
        * advisories[e["advisory_id"]]["severity"]
        * (10 if e["exploited"] else 1)
        * (5 if e["overdue"] else 1)
    )


def _norm_reqs_dict(release_reqs, ver_key=version_key):
    if not release_reqs:
        return {}
    out = {}
    for (eco, pkg, k), reqs in release_reqs.items():
        vk = ver_key(eco, k) if isinstance(k, str) else k
        out[(eco, pkg, vk)] = reqs
    return out


def compute_via_map(packages, release_reqs, ver_key=version_key):
    """Compute via[eco, pkg] -> sorted list of top-level package names reaching (eco, pkg)."""
    by_eco = defaultdict(dict)
    for item in packages:
        by_eco[item["ecosystem"]][item["package"]] = item["version"]
    via = {}
    for eco, pkg_vers in by_eco.items():
        pkgs = set(pkg_vers.keys())
        adj = {p: [] for p in pkgs}
        indeg = {p: 0 for p in pkgs}
        for p, v in pkg_vers.items():
            vk = ver_key(eco, v)
            for req in (release_reqs.get((eco, p, vk), ()) if release_reqs else ()):
                rp = req["package"]
                if rp in pkgs:
                    adj[p].append(rp)
                    indeg[rp] += 1
        top_levels = sorted(p for p, deg in indeg.items() if deg == 0)
        for p in pkgs:
            via[(eco, p)] = []
        for t in top_levels:
            seen = {t}
            stack = [t]
            while stack:
                cur = stack.pop()
                via[(eco, cur)].append(t)
                for nxt in adj[cur]:
                    if nxt not in seen:
                        seen.add(nxt)
                        stack.append(nxt)
    return via


def rule3_reqs_hold(eco, inv_eco, upgrades_eco, reqs_vk_map, ver_key=version_key):
    """Check Stage 3/4 Rule 3 requirement clause for one deployment and ecosystem."""
    if not reqs_vk_map:
        return True
    after = dict(inv_eco)
    after.update(upgrades_eco)
    after_vk = {p: ver_key(eco, v) for p, v in after.items()}
    for p, vk in after_vk.items():
        p_up = p in upgrades_eco
        reqs = reqs_vk_map.get((eco, p, vk), ())
        if not reqs:
            continue
        for req in reqs:
            rp = req["package"]
            if p_up or (rp in upgrades_eco):
                rvk = after_vk.get(rp)
                if rvk is None or not in_range(eco, rvk, req["range"], ver_key):
                    return False
    return True


def find_closing_set_on_dep(
    eco, inv_eco, cur_U_eco, target_pkg, target_adv_ranges_list,
    releases, reqs_vk_map, yanked,
    shared_slots, rem_slots, ver_key=version_key, minimize_upgrades=True
):
    if target_pkg in cur_U_eco or target_pkg not in inv_eco:
        return None
    cur_v_target = inv_eco[target_pkg]
    cur_vk_target = ver_key(eco, cur_v_target)
    target_vers = [
        v for v in releases.get((eco, target_pkg), ())
        if (eco, target_pkg, v) not in yanked
        and ver_key(eco, v) > cur_vk_target
        and any(not in_ranges(eco, ver_key(eco, v), rngs, ver_key) for rngs in target_adv_ranges_list)
    ]
    if not target_vers:
        return None

    cur_vk = {p: ver_key(eco, v) for p, v in inv_eco.items()}
    cur_reqs = {p: (reqs_vk_map.get((eco, p, cur_vk[p]), ()) if reqs_vk_map else ()) for p in inv_eco}
    eco_pkgs = set(inv_eco.keys())
    cand_cache = {}

    endpoints = defaultdict(set)
    for r in eco_pkgs:
        r_cvk = cur_vk[r]
        if r in cur_U_eco:
            r_vks = [ver_key(eco, cur_U_eco[r])]
        else:
            r_vks = [r_cvk] + [
                ver_key(eco, v) for v in releases.get((eco, r), ())
                if (eco, r, v) not in yanked and ver_key(eco, v) > r_cvk
            ]
        for rvk in r_vks:
            for req in (reqs_vk_map.get((eco, r, rvk), ()) if reqs_vk_map else ()):
                rp = req["package"]
                if rp in eco_pkgs:
                    rng = req["range"]
                    if rng["introduced"] is not None:
                        endpoints[rp].add(ver_key(eco, rng["introduced"]))
                    if rng["fixed"] is not None:
                        endpoints[rp].add(ver_key(eco, rng["fixed"]))
    ep_sorted = {p: sorted(eps) for p, eps in endpoints.items()}

    def _canon_reqs(reqs):
        if not reqs:
            return ()
        return tuple(sorted(
            (r["package"], r["range"]["introduced"], r["range"]["fixed"])
            for r in reqs
        ))

    def get_cands(p):
        c = cand_cache.get(p)
        if c is not None:
            return c
        cvk = cur_vk[p]
        eps = ep_sorted.get(p, ())
        seen_eq = set()
        lst = []
        for v in releases.get((eco, p), ()):
            if (eco, p, v) in yanked:
                continue
            vk = ver_key(eco, v)
            if vk <= cvk:
                continue
            cost = 0 if (eco != "plain" and (eco, p, vk) in shared_slots) else 1
            if cost > rem_slots:
                continue
            reqs = reqs_vk_map.get((eco, p, vk), ()) if reqs_vk_map else ()
            if any(r["package"] not in eco_pkgs for r in reqs):
                continue
            eq = (cost, bisect_right(eps, vk) if eps else 0, _canon_reqs(reqs))
            if eq in seen_eq:
                continue
            seen_eq.add(eq)
            lst.append((v, vk, reqs, cost))
        lst.sort(key=lambda x: (x[3], x[1]))
        cand_cache[p] = lst
        return lst

    valid_target_cands = []
    t_eps = ep_sorted.get(target_pkg, ())
    seen_t_eq = set()
    for v in target_vers:
        vk = ver_key(eco, v)
        cost = 0 if (eco != "plain" and (eco, target_pkg, vk) in shared_slots) else 1
        if cost > rem_slots:
            continue
        reqs = reqs_vk_map.get((eco, target_pkg, vk), ()) if reqs_vk_map else ()
        if any(r["package"] not in eco_pkgs for r in reqs):
            continue
        eq = (cost, bisect_right(t_eps, vk) if t_eps else 0, _canon_reqs(reqs))
        if eq in seen_t_eq:
            continue
        seen_t_eq.add(eq)
        valid_target_cands.append((v, vk, reqs, cost))
    if not valid_target_cands:
        return None

    rev_cur = defaultdict(list)
    for q, reqs in cur_reqs.items():
        if q in cur_U_eco:
            continue
        for r in reqs:
            rp = r["package"]
            if rp in eco_pkgs:
                rev_cur[rp].append((q, r["range"]))

    base_assigned = {
        p: (v, ver_key(eco, v), reqs_vk_map.get((eco, p, ver_key(eco, v)), ()) if reqs_vk_map else ())
        for p, v in cur_U_eco.items()
    }

    free_shared_pkgs = 0
    if eco != "plain" and shared_slots:
        for p in eco_pkgs:
            if p not in cur_U_eco:
                cvk = cur_vk[p]
                if any(ver_key(eco, v) > cvk and (eco, p, ver_key(eco, v)) in shared_slots
                       for v in releases.get((eco, p), ())):
                    free_shared_pkgs += 1
    max_possible = min(len(eco_pkgs) - len(cur_U_eco), rem_slots + free_shared_pkgs)
    if max_possible <= 0:
        return None

    def search_with_budget(max_extra_upgrades):
        hit_depth_limit = False

        def dfs(assigned, slots_used, extra_count):
            nonlocal hit_depth_limit
            forced = {}
            for u, (uv, uvk, ureqs) in assigned.items():
                for r in ureqs:
                    rp = r["package"]
                    rng = r["range"]
                    if rp in assigned:
                        if not in_range(eco, assigned[rp][1], rng, ver_key):
                            return None
                    else:
                        if not in_range(eco, cur_vk[rp], rng, ver_key):
                            forced.setdefault(rp, []).append(rng)
                for q, rng in rev_cur.get(u, ()):
                    if q not in assigned:
                        if not in_range(eco, uvk, rng, ver_key):
                            forced.setdefault(q, [])

            if not forced:
                return {p: val[0] for p, val in assigned.items() if p not in cur_U_eco}

            if extra_count + len(forced) > max_extra_upgrades:
                hit_depth_limit = True
                return None

            best_q = None
            best_cands = None
            for q, rngs in forced.items():
                q_cands = []
                for v, vk, reqs, cost in get_cands(q):
                    if slots_used + cost > rem_slots:
                        continue
                    if rngs and not all(in_range(eco, vk, rng, ver_key) for rng in rngs):
                        continue
                    ok = True
                    for r in reqs:
                        rp = r["package"]
                        if rp in assigned and not in_range(eco, assigned[rp][1], r["range"], ver_key):
                            ok = False
                            break
                    if not ok:
                        continue
                    for u, (uv, uvk, ureqs) in assigned.items():
                        for ur in ureqs:
                            if ur["package"] == q and not in_range(eco, vk, ur["range"], ver_key):
                                ok = False
                                break
                        if not ok:
                            break
                    if ok:
                        q_cands.append((v, vk, reqs, cost))
                if not q_cands:
                    return None
                if best_cands is None or len(q_cands) < len(best_cands):
                    best_q = q
                    best_cands = q_cands
                    if len(best_cands) == 1:
                        break

            for v, vk, reqs, cost in best_cands:
                assigned[best_q] = (v, vk, reqs)
                res = dfs(assigned, slots_used + cost, extra_count + 1)
                if res is not None:
                    return res
                del assigned[best_q]
            return None

        for v, vk, reqs, cost in valid_target_cands:
            if cost > rem_slots:
                continue
            assigned = dict(base_assigned)
            assigned[target_pkg] = (v, vk, reqs)
            res = dfs(assigned, cost, 1)
            if res is not None:
                return res
        return "DEPTH" if hit_depth_limit else None

    if minimize_upgrades:
        for k in range(1, max_possible + 1):
            res = search_with_budget(k)
            if res == "DEPTH":
                continue
            if res is not None:
                return res
        return None
    res = search_with_budget(max_possible)
    return None if res == "DEPTH" else res


def validate_plan_rules(day, slots, deployments, releases, advisories, exposures,
                        yanked, frozen, upgrades, ver_key=version_key, release_reqs=None):
    """Exact Stage 4 Rule 3 & Rule 4 validator (accepted exposures excluded from Rule 4)."""
    reqs_vk_map = _norm_reqs_dict(release_reqs, ver_key)
    inv = {}
    for d, dep in deployments.items():
        inv[d] = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}

    released_map = {}
    for (eco, pkg), vers in releases.items():
        rm = {}
        for v in vers:
            rm[ver_key(eco, v)] = v
        released_map[(eco, pkg)] = rm

    used_dp = set()
    used_slots = 0
    shared_slots = set()
    u_by_dep = defaultdict(dict)

    for u in upgrades:
        d = u["deployment_id"]
        eco = u["ecosystem"]
        pkg = u["package"]
        ver = u["version"]
        assert d in deployments, f"unknown deployment {d}"
        assert d not in frozen, f"deployment {d} frozen on day {day}"
        assert day % 7 in deployments[d]["windows"], f"deployment {d} outside window on day {day}"
        assert (d, eco, pkg) not in used_dp, f"duplicate upgrade {(d, eco, pkg)}"
        used_dp.add((d, eco, pkg))
        cur_v = inv[d].get((eco, pkg))
        assert cur_v is not None, f"deployment {d} does not run {(eco, pkg)}"
        rel_v = released_map.get((eco, pkg), {}).get(ver_key(eco, ver))
        assert rel_v is not None, f"unreleased {(eco, pkg, ver)}"
        assert (eco, pkg, rel_v) not in yanked, f"yanked {(eco, pkg, rel_v)}"
        vk = ver_key(eco, ver)
        assert vk > ver_key(eco, cur_v), f"not newer: {ver} <= {cur_v}"
        u_by_dep[d].setdefault(eco, {})[pkg] = ver
        if eco == "plain":
            used_slots += 1
        else:
            skey = (eco, pkg, vk)
            if skey not in shared_slots:
                shared_slots.add(skey)
                used_slots += 1

    assert used_slots <= slots, f"used {used_slots} slots > {slots}"

    for d, by_eco in u_by_dep.items():
        for eco, upgrades_eco in by_eco.items():
            inv_eco = {p: v for (e2, p), v in inv[d].items() if e2 == eco}
            assert rule3_reqs_hold(eco, inv_eco, upgrades_eco, reqs_vk_map, ver_key), (
                f"Rule 3 requirement broken on {d} ({eco}) with upgrades {upgrades_eco}"
            )

    if used_slots < slots:
        rem_slots = slots - used_slots
        exp_by_dep_eco_pkg = defaultdict(list)
        for e in exposures:
            if is_accepted_on(e, day):
                continue
            exp_by_dep_eco_pkg[(e["deployment_id"], e["ecosystem"], e["package"])].append(e)
        checked_sigs = set()
        for (d, eco, pkg), rows in exp_by_dep_eco_pkg.items():
            if (d, eco, pkg) in used_dp:
                continue
            if d in frozen or day % 7 not in deployments[d]["windows"]:
                continue
            inv_eco = {p: v for (e2, p), v in inv[d].items() if e2 == eco}
            cur_U_eco = u_by_dep.get(d, {}).get(eco, {})
            sig = (eco, pkg, tuple(sorted(inv_eco.items())), tuple(sorted(cur_U_eco.items())),
                   tuple(sorted(e["advisory_id"] for e in rows)))
            if sig in checked_sigs:
                continue
            checked_sigs.add(sig)
            rngs_list = [advisories[e["advisory_id"]]["ranges"] for e in rows]
            witness = find_closing_set_on_dep(
                eco, inv_eco, cur_U_eco, pkg, rngs_list,
                releases, reqs_vk_map, yanked,
                shared_slots, rem_slots, ver_key, minimize_upgrades=False
            )
            if witness is not None:
                raise AssertionError(
                    f"Rule 4 violated on day {day}: used {used_slots}/{slots} slots, "
                    f"but {(d, eco, pkg)} can close exposure via {witness}"
                )


def reference_plan(day, slots, deployments, releases, advisories, exposures,
                   yanked, frozen, ver_key=version_key, release_reqs=None):
    """Literal Stage 4 'A starting policy': Stage 3 policy with accepted exposures omitted."""
    if slots <= 0 or not exposures:
        return []

    reqs_vk_map = _norm_reqs_dict(release_reqs, ver_key)
    mod7 = day % 7
    eligible_deps = {
        d for d, dep in deployments.items()
        if d not in frozen and mod7 in dep["windows"]
    }
    if not eligible_deps:
        return []

    pkg_vers = {}
    pkg_vks = {}
    pkg_reqs_compiled = {}
    for (eco, p), vers in releases.items():
        allowed_v = []
        allowed_vk = []
        for v in vers:
            vk = ver_key(eco, v)
            if (eco, p, v) not in yanked:
                allowed_v.append(v)
                allowed_vk.append(vk)
            reqs = reqs_vk_map.get((eco, p, vk), ())
            if reqs:
                pkg_reqs_compiled[(eco, p, vk)] = tuple(
                    (r["package"],
                     ver_key(eco, r["range"]["introduced"]) if r["range"]["introduced"] is not None else None,
                     ver_key(eco, r["range"]["fixed"]) if r["range"]["fixed"] is not None else None)
                    for r in reqs
                )
        pkg_vers[(eco, p)] = allowed_v
        pkg_vks[(eco, p)] = allowed_vk

    adv_compiled = {}
    for aid, adv in advisories.items():
        eco = adv["ecosystem"]
        adv_compiled[aid] = tuple(
            (ver_key(eco, r["introduced"]) if r["introduced"] is not None else None,
             ver_key(eco, r["fixed"]) if r["fixed"] is not None else None)
            for r in adv["ranges"]
        )

    def _in_comp_ranges(vk, crngs):
        for lo, hi in crngs:
            if (lo is None or lo <= vk) and (hi is None or vk < hi):
                return True
        return False

    closing_cache = {}

    def get_closing_cands(eco, p, aid, cur_vk):
        ck = (aid, cur_vk)
        res = closing_cache.get(ck)
        if res is not None:
            return res
        vers = pkg_vers.get((eco, p), ())
        vks = pkg_vks.get((eco, p), ())
        crngs = adv_compiled[aid]
        out = [(v, vk) for v, vk in zip(vers, vks) if vk > cur_vk and not _in_comp_ranges(vk, crngs)]
        closing_cache[ck] = out
        return out

    scored = []
    for e in exposures:
        if is_accepted_on(e, day):
            continue
        d = e["deployment_id"]
        if d not in eligible_deps:
            continue
        eco, p, a = e["ecosystem"], e["package"], e["advisory_id"]
        cur_vk = ver_key(eco, e["version"])
        if get_closing_cands(eco, p, a, cur_vk):
            w = (
                deployments[d]["criticality"]
                * advisories[a]["severity"]
                * (10 if e["exploited"] else 1)
                * (5 if e["overdue"] else 1)
            )
            scored.append((-w, d, a, eco, p, cur_vk))

    if not scored:
        return []
    scored.sort()

    dep_eco_state = {}
    inv_eco_sig = {}
    for d in eligible_deps:
        dep = deployments[d]
        by_e_vk = defaultdict(dict)
        by_e_inv = defaultdict(dict)
        by_e_reqs = defaultdict(dict)
        by_e_rev = defaultdict(lambda: defaultdict(list))
        for item in dep["packages"]:
            eco, p, ver = item["ecosystem"], item["package"], item["version"]
            vk = ver_key(eco, ver)
            by_e_inv[eco][p] = ver
            by_e_vk[eco][p] = vk
            by_e_reqs[eco][p] = pkg_reqs_compiled.get((eco, p, vk), ())
        for eco, p_reqs in by_e_reqs.items():
            inv_eco_sig[(d, eco)] = tuple(sorted(by_e_inv[eco].items()))
            for q, reqs in p_reqs.items():
                for rp, lo, hi in reqs:
                    by_e_rev[eco][rp].append((q, lo, hi))
        dep_eco_state[d] = (by_e_inv, by_e_vk, by_e_reqs, by_e_rev)

    u_by_dep = defaultdict(lambda: defaultdict(dict))
    used_dp = set()
    used_slots = 0
    shared_slots = set()
    shared_by_pkg = defaultdict(list)
    result = []

    def can_add_single(d, eco, p, vk):
        _, by_e_vk, _, by_e_rev = dep_eco_state[d]
        inv_vk = by_e_vk[eco]
        cur_U = u_by_dep[d][eco]
        reqs = pkg_reqs_compiled.get((eco, p, vk), ())
        for rp, lo, hi in reqs:
            if rp not in inv_vk:
                return False
            rvk = cur_U[rp][1] if rp in cur_U else inv_vk[rp]
            if not ((lo is None or lo <= rvk) and (hi is None or rvk < hi)):
                return False
        for q, (_, _, qreqs) in cur_U.items():
            for rp, lo, hi in qreqs:
                if rp == p and not ((lo is None or lo <= vk) and (hi is None or vk < hi)):
                    return False
        for q, lo, hi in by_e_rev[eco].get(p, ()):
            if q not in cur_U:
                if not ((lo is None or lo <= vk) and (hi is None or vk < hi)):
                    return False
        return True

    def add_upgrades(d, eco, upgrades_dict):
        nonlocal used_slots
        for p, v in upgrades_dict.items():
            vk = ver_key(eco, v)
            reqs = pkg_reqs_compiled.get((eco, p, vk), ())
            u_by_dep[d][eco][p] = (v, vk, reqs)
            used_dp.add((d, eco, p))
            result.append({"deployment_id": d, "ecosystem": eco, "package": p, "version": v})
            if eco == "plain":
                used_slots += 1
            else:
                skey = (eco, p, vk)
                if skey not in shared_slots:
                    shared_slots.add(skey)
                    used_slots += 1
                    insort(shared_by_pkg[(eco, p)], (vk, v))

    active_scored = scored
    while active_scored:
        added_in_walk = False
        next_active = []
        single_cache = {}
        for item in active_scored:
            neg_w, d, a, eco, p, cur_vk = item
            if (d, eco, p) in used_dp:
                continue
            if used_slots >= slots:
                if eco == "plain":
                    continue
                next_active.append(item)
                s_cands = shared_by_pkg.get((eco, p))
                if not s_cands:
                    continue
                cur_U = u_by_dep[d][eco]
                cur_U_sig = tuple(sorted((pkg, val[0]) for pkg, val in cur_U.items())) if cur_U else ()
                ck = (1, eco, p, a, cur_vk, inv_eco_sig[(d, eco)], cur_U_sig, len(s_cands))
                if ck in single_cache:
                    chosen = single_cache[ck]
                else:
                    crngs = adv_compiled[a]
                    chosen = None
                    for vk, v in s_cands:
                        if vk > cur_vk and not _in_comp_ranges(vk, crngs):
                            if can_add_single(d, eco, p, vk):
                                chosen = v
                                break
                    single_cache[ck] = chosen
                if chosen is not None:
                    add_upgrades(d, eco, {p: chosen})
                    added_in_walk = True
                    next_active.pop()
                continue

            next_active.append(item)
            cur_U = u_by_dep[d][eco]
            cur_U_sig = tuple(sorted((pkg, val[0]) for pkg, val in cur_U.items())) if cur_U else ()
            ck = (0, eco, p, a, cur_vk, inv_eco_sig[(d, eco)], cur_U_sig)
            if ck in single_cache:
                chosen = single_cache[ck]
            else:
                chosen = None
                for v, vk in get_closing_cands(eco, p, a, cur_vk):
                    if can_add_single(d, eco, p, vk):
                        chosen = v
                        break
                single_cache[ck] = chosen
            if chosen is not None:
                add_upgrades(d, eco, {p: chosen})
                added_in_walk = True
                next_active.pop()

        active_scored = next_active
        if added_in_walk:
            continue

        added_set = False
        set_cache = {}
        for item in active_scored:
            _, d, a, eco, p, cur_vk = item
            if (d, eco, p) in used_dp:
                continue
            rem_slots = slots - used_slots
            if rem_slots <= 0 and eco == "plain":
                continue
            by_e_inv = dep_eco_state[d][0]
            inv_eco = by_e_inv[eco]
            cur_U_eco = {pkg: val[0] for pkg, val in u_by_dep[d][eco].items()}
            sh_sub = tuple(sorted(
                (pkg, vk) for (ec, pkg, vk) in shared_slots if ec == eco
            )) if eco != "plain" else ()
            skey = (eco, p, a, inv_eco_sig[(d, eco)], tuple(sorted(cur_U_eco.items())), sh_sub, rem_slots)
            if skey in set_cache:
                res_set = set_cache[skey]
            else:
                res_set = find_closing_set_on_dep(
                    eco, inv_eco, cur_U_eco, p, [advisories[a]["ranges"]],
                    releases, reqs_vk_map, yanked,
                    shared_slots, rem_slots, ver_key, minimize_upgrades=True
                )
                set_cache[skey] = res_set
            if res_set:
                add_upgrades(d, eco, res_set)
                added_set = True
                break
        if not added_set:
            break

    return result


class SimFleet:
    """Independent Stage 4 fleet state machine with moment-ordered history,
    amendments, withdrawals, late exploited, late scans, known/as_of, and acceptances."""

    def __init__(self, deployments):
        self.day = 0
        self._seq = 0
        self._req_days = []  # (seq, day) in acceptance order
        self.deployments = {}
        self.releases = {}
        self.release_map = {}
        self.release_requires = {}
        self.yanked = set()
        self.advisories = {}       # aid -> current view dict
        self.adv_history = {}      # aid -> [(day, seq, ranges, severity)]
        self.adv_withdrawn = {}    # aid -> (day, seq) or None
        self.adv_exploited = {}    # aid -> (accept_day, accept_seq, exploited_day)
        self.by_package = {}
        self.freezes = {}
        self.acceptances = defaultdict(list)  # (d, a) -> [(accept_day, accept_seq, from_d, until_d)]
        self.inventory = {}
        self.scan_hist = {}        # d -> [(day, seq, inv_dict, norm_pkgs)] sorted by (day, seq)
        self.pkg_scan_hist = defaultdict(list)  # (d, eco, pkg) -> [(day, seq, ver_or_None)]
        self.settings_hist = {}    # d -> [(day, seq, crit, windows)]
        self.opened = {}           # d -> {aid: opened_day} (current day fast cache)
        self._via_cache = {}
        for dep in deployments:
            d = dep["deployment_id"]
            self.deployments[d] = {
                "deployment_id": d,
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "windows": list(dep["windows"]),
                "packages": [],
                "last_scan_day": None,
            }
            self.inventory[d] = {}
            self.scan_hist[d] = []
            self.settings_hist[d] = [(0, 0, dep["criticality"], list(dep["windows"]))]
            self.opened[d] = {}

    def _next_seq(self, day):
        if day > self.day:
            self.day = day
        self._seq += 1
        self._req_days.append((self._seq, day))
        return self._seq

    def _cutoff_seq(self, known):
        if known is None:
            return _INF
        for s, d in self._req_days:
            if d > known:
                return s
        return _INF

    def add_release(self, eco, pkg, ver, requires=(), day=0):
        self._next_seq(day)
        vk = version_key(eco, ver)
        rmap = self.release_map.setdefault((eco, pkg), {})
        if vk not in rmap:
            rmap[vk] = ver
            insort(self.releases.setdefault((eco, pkg), []), ver, key=lambda x: version_key(eco, x))
            self.release_requires[(eco, pkg, vk)] = list(requires) if requires else []
            self._via_cache.clear()

    def yank(self, eco, pkg, ver, day=0):
        self._next_seq(day)
        vk = version_key(eco, ver)
        rel_ver = self.release_map[(eco, pkg)][vk]
        self.yanked.add((eco, pkg, rel_ver))

    def add_advisory(self, adv, day):
        seq = self._next_seq(day)
        eco, pkg = adv["ecosystem"], adv["package"]
        a = adv["advisory_id"]
        rec = {
            "advisory_id": a,
            "ecosystem": eco,
            "package": pkg,
            "ranges": adv["ranges"],
            "severity": adv["severity"],
            "likelihood": adv["likelihood"],
            "published_day": day,
            "exploited_day": None,
            "amended_day": None,
            "withdrawn_day": None,
        }
        self.advisories[a] = rec
        self.adv_history[a] = [(day, seq, adv["ranges"], adv["severity"])]
        self.adv_withdrawn[a] = None
        self.by_package.setdefault((eco, pkg), []).append(a)
        for d in self.deployments:
            self._refresh_current(d, a, day)

    def amend_advisory(self, aid, day, ranges=None, severity=None):
        seq = self._next_seq(day)
        adv = self.advisories[aid]
        if self.adv_withdrawn[aid] is not None:
            raise ValueError(f"withdrawn advisory {aid}")
        if ranges is not None:
            adv["ranges"] = ranges
        if severity is not None:
            adv["severity"] = severity
        adv["amended_day"] = day
        self.adv_history[aid].append((day, seq, adv["ranges"], adv["severity"]))
        if ranges is not None:
            for d in self.deployments:
                self._recompute_pair_current(d, aid)

    def withdraw_advisory(self, aid, day):
        seq = self._next_seq(day)
        adv = self.advisories[aid]
        if self.adv_withdrawn[aid] is not None:
            raise ValueError(f"already withdrawn {aid}")
        adv["withdrawn_day"] = day
        self.adv_withdrawn[aid] = (day, seq)
        for d in self.deployments:
            self.opened[d].pop(aid, None)

    def mark_exploited(self, aid, day, since=None):
        seq = self._next_seq(day)
        exp_d = day if since is None else since
        if exp_d < self.advisories[aid]["published_day"] or exp_d > day:
            raise ValueError(f"invalid exploited since={exp_d} on day={day}")
        self.advisories[aid]["exploited_day"] = exp_d
        self.adv_exploited[aid] = (day, seq, exp_d)

    def add_freeze(self, d, lo, hi, day=0):
        self._next_seq(day)
        self.freezes.setdefault(d, []).append((lo, hi))

    def add_acceptance(self, d, aid, from_day, until_day):
        seq = self._next_seq(from_day)
        self.acceptances[(d, aid)].append((from_day, seq, from_day, until_day))

    def change_deployment(self, d, criticality=None, windows=None, day=0):
        seq = self._next_seq(day)
        if criticality is not None:
            self.deployments[d]["criticality"] = criticality
        if windows is not None:
            self.deployments[d]["windows"] = list(windows)
        self.settings_hist[d].append((day, seq, self.deployments[d]["criticality"], list(self.deployments[d]["windows"])))

    def scan(self, d, packages, day):
        seq = self._next_seq(day)
        new = {}
        norm = []
        for p in packages:
            eco, pkg, ver = p["ecosystem"], p["package"], p["version"]
            new[(eco, pkg)] = ver
            norm.append({"ecosystem": eco, "package": pkg, "version": ver})
        norm.sort(key=lambda x: (x["ecosystem"], x["package"]))

        hist = self.scan_hist[d]
        is_late = bool(hist) and day < hist[-1][0]
        insort(hist, (day, seq, new, norm), key=lambda x: (x[0], x[1]))

        if not is_late:
            old, self.inventory[d] = self.inventory[d], new
            for key in old.keys() | new.keys():
                v_new = new.get(key)
                if old.get(key) != v_new:
                    insort(self.pkg_scan_hist[(d, key[0], key[1])], (day, seq, v_new), key=lambda x: (x[0], x[1]))
                    for a in self.by_package.get(key, ()):
                        self._refresh_current(d, a, day)
            self.deployments[d]["packages"] = norm
            self.deployments[d]["last_scan_day"] = day
            self._via_cache.pop(d, None)
        else:
            # Late scan: rebuild per-package timelines for d from scan_hist[d] and recompute affected exposures.
            for key in [k for k in self.pkg_scan_hist if k[0] == d]:
                del self.pkg_scan_hist[key]
            affected_keys = set()
            prev_inv = {}
            for s_day, s_seq, s_inv, _ in hist:
                for key in prev_inv.keys() | s_inv.keys():
                    v_new = s_inv.get(key)
                    if prev_inv.get(key) != v_new:
                        self.pkg_scan_hist[(d, key[0], key[1])].append((s_day, s_seq, v_new))
                        affected_keys.add(key)
                prev_inv = s_inv
            for key in affected_keys:
                for a in self.by_package.get(key, ()):
                    self._recompute_pair_current(d, a)
            latest_day, _, latest_inv, latest_norm = hist[-1]
            self.inventory[d] = latest_inv
            self.deployments[d]["packages"] = latest_norm
            self.deployments[d]["last_scan_day"] = latest_day
            self._via_cache.pop(d, None)

    def _refresh_current(self, d, a, day):
        if self.adv_withdrawn[a] is not None:
            self.opened[d].pop(a, None)
            return
        adv = self.advisories[a]
        v = self.inventory[d].get((adv["ecosystem"], adv["package"]))
        if v and in_ranges(adv["ecosystem"], version_key(adv["ecosystem"], v), adv["ranges"]):
            self.opened[d].setdefault(a, day)
        else:
            self.opened[d].pop(a, None)

    def _pair_intervals(self, d, a, cutoff_seq=_INF):
        adv = self.advisories[a]
        eco, pkg = adv["ecosystem"], adv["package"]
        ah = [x for x in self.adv_history[a] if x[1] < cutoff_seq]
        if not ah:
            return [], None, None
        wd = self.adv_withdrawn[a]
        if wd is not None and wd[1] >= cutoff_seq:
            wd = None
        sh = [x for x in self.pkg_scan_hist.get((d, eco, pkg), ()) if x[1] < cutoff_seq]
        if not sh:
            return [], ah, wd

        # Merge sorted timelines (day, seq, kind, data)
        events = []
        for day, seq, rngs, sev in ah:
            events.append((day, seq, 0, rngs))
        for day, seq, ver in sh:
            events.append((day, seq, 1, ver))
        if wd is not None:
            events.append((wd[0], wd[1], 2, None))
        events.sort(key=lambda x: (x[0], x[1]))

        cur_rngs = None
        cur_ver = None
        is_wd = False
        open_m = None
        ivals = []
        for m_day, m_seq, kind, data in events:
            if kind == 0:
                cur_rngs = data
            elif kind == 1:
                cur_ver = data
            else:
                is_wd = True
            holds = (not is_wd) and (cur_rngs is not None) and (cur_ver is not None) and in_ranges(eco, version_key(eco, cur_ver), cur_rngs)
            if holds and open_m is None:
                open_m = (m_day, m_seq)
            elif not holds and open_m is not None:
                ivals.append((open_m, (m_day, m_seq)))
                open_m = None
        if open_m is not None:
            ivals.append((open_m, None))
        return ivals, ah, wd

    def _recompute_pair_current(self, d, a):
        ivals, _, _ = self._pair_intervals(d, a, _INF)
        if ivals and ivals[-1][1] is None:
            self.opened[d][a] = ivals[-1][0][0]
        else:
            self.opened[d].pop(a, None)

    def _accepted_until_on(self, d, a, target_day, cutoff_seq=_INF):
        best = None
        for _, seq, fr, un in self.acceptances.get((d, a), ()):
            if seq < cutoff_seq and fr <= target_day <= un:
                if best is None or un > best:
                    best = un
        return best

    def _get_via(self, d):
        vm = self._via_cache.get(d)
        if vm is None:
            vm = compute_via_map(
                self.deployments[d]["packages"], self.release_requires, version_key
            )
            self._via_cache[d] = vm
        return vm

    def exposures(self, day=None, as_of=None, known=None):
        target_day = self.day if (day is None and as_of is None) else (day if as_of is None else as_of)
        cutoff_seq = self._cutoff_seq(known)

        if as_of is None and known is None:
            rows = []
            for d in sorted(self.deployments):
                if not self.opened[d]:
                    continue
                via_map = self._get_via(d)
                for a in sorted(self.opened[d]):
                    adv = self.advisories[a]
                    eco, pkg = adv["ecosystem"], adv["package"]
                    start = self.opened[d][a]
                    due = start + deadline_days(adv["severity"])
                    au = self._accepted_until_on(d, a, target_day, _INF)
                    exp_flag = adv["exploited_day"] is not None and adv["exploited_day"] <= target_day
                    rows.append({
                        "deployment_id": d,
                        "advisory_id": a,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": self.inventory[d][(eco, pkg)],
                        "via": via_map.get((eco, pkg), []),
                        "opened_day": start,
                        "fix_by": due,
                        "exploited": exp_flag,
                        "overdue": False if au is not None else (target_day > due),
                        "accepted_until": au,
                    })
            return rows

        # Historical / known view
        rows = []
        for d in sorted(self.deployments):
            # Scan at target_day with cutoff_seq
            inv = {}
            norm = []
            for sd, sseq, sinv, snorm in self.scan_hist[d]:
                if sseq < cutoff_seq and sd <= target_day:
                    inv = sinv
                    norm = snorm
            if not inv:
                continue
            via_map = compute_via_map(norm, self.release_requires, version_key)
            for a in sorted(self.advisories):
                ivals, ah, _ = self._pair_intervals(d, a, cutoff_seq)
                if not ivals:
                    continue
                opened_day = None
                for om, cm in ivals:
                    if om[0] <= target_day and (cm is None or target_day < cm[0]):
                        opened_day = om[0]
                        break
                if opened_day is None:
                    continue
                sev = None
                for ad_day, _, _, ad_sev in ah:
                    if ad_day <= target_day:
                        sev = ad_sev
                due = opened_day + deadline_days(sev)
                au = self._accepted_until_on(d, a, target_day, cutoff_seq)
                ex_rec = self.adv_exploited.get(a)
                exp_flag = ex_rec is not None and ex_rec[1] < cutoff_seq and ex_rec[2] <= target_day
                adv = self.advisories[a]
                eco, pkg = adv["ecosystem"], adv["package"]
                rows.append({
                    "deployment_id": d,
                    "advisory_id": a,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": inv[(eco, pkg)],
                    "via": via_map.get((eco, pkg), []),
                    "opened_day": opened_day,
                    "fix_by": due,
                    "exploited": exp_flag,
                    "overdue": False if au is not None else (target_day > due),
                    "accepted_until": au,
                })
        return rows

    def day_loss(self, day):
        total = 0
        for d, opened in self.opened.items():
            if not opened:
                continue
            crit = self.deployments[d]["criticality"]
            sub = 0
            for a, start in opened.items():
                if self._accepted_until_on(d, a, day, _INF) is not None:
                    continue
                adv = self.advisories[a]
                due = start + deadline_days(adv["severity"])
                mult = (10 if adv["exploited_day"] is not None and adv["exploited_day"] <= day else 1) * (5 if day > due else 1)
                sub += adv["severity"] * mult
            total += crit * sub
        return total


def simulate_quarter(scenario, planner_fn, check_rules=True):
    fleet = SimFleet(scenario["deployments"])
    days_events = scenario["events_by_day"]
    num_days = scenario["num_days"]
    fail_prob = scenario.get("upgrade_fail_prob", 0.0)
    rng = random.Random(scenario.get("fail_seed", 0)) if fail_prob > 0.0 else None

    total_loss = 0
    max_ms = 0.0
    times_ms = []
    total_upgrades = 0
    total_slots_used = 0

    for day in range(num_days):
        ev = days_events.get(day, {})
        for rel in ev.get("releases", ()):
            if len(rel) == 3:
                eco, pkg, ver = rel
                reqs = ()
            else:
                eco, pkg, ver, reqs = rel
            fleet.add_release(eco, pkg, ver, reqs, day=day)
        for eco, pkg, ver in ev.get("yanks", ()):
            fleet.yank(eco, pkg, ver, day=day)
        for adv in ev.get("advisories", ()):
            fleet.add_advisory(adv, day)
        for am in ev.get("amendments", ()):
            aid, rngs, sev = am
            fleet.amend_advisory(aid, day, ranges=rngs, severity=sev)
        for aid in ev.get("withdrawals", ()):
            fleet.withdraw_advisory(aid, day)
        for ex in ev.get("exploited", ()):
            if isinstance(ex, tuple):
                fleet.mark_exploited(ex[0], day, since=ex[1])
            else:
                fleet.mark_exploited(ex, day)
        for d, lo, hi in ev.get("freezes", ()):
            fleet.add_freeze(d, lo, hi, day=day)
        for d, aid, until in ev.get("acceptances", ()):
            fleet.add_acceptance(d, aid, day, until)
        for d, crit, win in ev.get("changes", ()):
            fleet.change_deployment(d, crit, win, day=day)
        for d, pkgs in ev.get("scans", ()):
            fleet.scan(d, pkgs, day)
        for d, pkgs, scan_day in ev.get("late_scans", ()):
            fleet.scan(d, pkgs, scan_day)

        if day in scenario["plan_slots"]:
            slots = scenario["plan_slots"][day]
            frozen = {
                d for d, spans in fleet.freezes.items()
                if any(lo <= day <= hi for lo, hi in spans)
            }
            exps = fleet.exposures(day)
            t0 = time.perf_counter()
            upgrades = planner_fn(
                day, slots, fleet.deployments, fleet.releases,
                fleet.advisories, exps, set(fleet.yanked), frozen, version_key,
                fleet.release_requires
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            times_ms.append(dt_ms)
            if dt_ms > max_ms:
                max_ms = dt_ms
            if check_rules:
                validate_plan_rules(
                    day, slots, fleet.deployments, fleet.releases,
                    fleet.advisories, exps, fleet.yanked, frozen, upgrades,
                    version_key, fleet.release_requires
                )
            by_dep = {}
            used_slots_today = set()
            for u in upgrades:
                by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
                if u["ecosystem"] == "plain":
                    total_slots_used += 1
                else:
                    used_slots_today.add((u["ecosystem"], u["package"], version_key(u["ecosystem"], u["version"])))
            total_slots_used += len(used_slots_today)
            total_upgrades += len(upgrades)
            for d, ups in by_dep.items():
                applied_ups = {}
                for k, v in ups.items():
                    if rng is not None and rng.random() < fail_prob:
                        continue
                    applied_ups[k] = v
                if applied_ups:
                    new_pkgs = [
                        {"ecosystem": eco, "package": pkg, "version": applied_ups.get((eco, pkg), ver)}
                        for (eco, pkg), ver in fleet.inventory[d].items()
                    ]
                    fleet.scan(d, new_pkgs, day)

        total_loss += fleet.day_loss(day)

    times_sorted = sorted(times_ms)
    p95_ms = times_sorted[int(0.95 * (len(times_sorted) - 1))] if times_sorted else 0.0
    return {
        "loss": total_loss,
        "max_ms": max_ms,
        "p95_ms": p95_ms,
        "mean_ms": (sum(times_ms) / len(times_ms)) if times_ms else 0.0,
        "upgrades": total_upgrades,
        "slots_used": total_slots_used,
    }
