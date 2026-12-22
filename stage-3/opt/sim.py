"""Independent Stage 3 simulator, rule validator, and literal starting policy."""
from bisect import bisect_right, insort
from collections import defaultdict
from functools import lru_cache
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


def exposure_weight(e, deployments, advisories):
    return (
        deployments[e["deployment_id"]]["criticality"]
        * advisories[e["advisory_id"]]["severity"]
        * (10 if e["exploited"] else 1)
        * (5 if e["overdue"] else 1)
    )


def _norm_reqs_dict(release_reqs, ver_key=version_key):
    if not release_reqs:
        return {}
    # Accepts keys (eco, pkg, vk) or (eco, pkg, ver_str)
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
    """Check Stage 3 Rule 3 requirement clause for one deployment and ecosystem."""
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
                    for u, (_, _, ureqs) in assigned.items():
                        for r in ureqs:
                            if r["package"] == q and not in_range(eco, vk, r["range"], ver_key):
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

            for v, vk, reqs, cost in best_cands:
                assigned[best_q] = (v, vk, reqs)
                res = dfs(assigned, slots_used + cost, extra_count + 1)
                if res is not None:
                    return res
                del assigned[best_q]
            return None

        for v, vk, reqs, cost in valid_target_cands:
            ok = True
            for r in reqs:
                rp = r["package"]
                if rp in base_assigned and not in_range(eco, base_assigned[rp][1], r["range"], ver_key):
                    ok = False
                    break
            if not ok:
                continue
            for u, (_, _, ureqs) in base_assigned.items():
                for r in ureqs:
                    if r["package"] == target_pkg and not in_range(eco, vk, r["range"], ver_key):
                        ok = False
                        break
                if not ok:
                    break
            if not ok:
                continue

            assigned = dict(base_assigned)
            assigned[target_pkg] = (v, vk, reqs)
            res = dfs(assigned, cost, 1)
            if res is not None:
                return res
        return "CUTOFF" if hit_depth_limit else None

    if minimize_upgrades:
        for k in range(1, max_possible + 1):
            res = search_with_budget(k)
            if res == "CUTOFF":
                continue
            return res
        return None
    res = search_with_budget(max_possible)
    return None if res == "CUTOFF" else res


def validate_plan_rules(day, slots, deployments, releases, advisories, exposures,
                        yanked, frozen, upgrades, ver_key=version_key, release_reqs=None):
    assert isinstance(upgrades, list), "upgrades must be a list"
    reqs_vk_map = _norm_reqs_dict(release_reqs, ver_key)
    inv = {}
    for d, dep in deployments.items():
        inv[d] = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}

    rel_exact = {key: set(vers) for key, vers in releases.items()}

    used_dp = set()
    used_slots = 0
    shared_slots = set()
    u_by_dep = defaultdict(dict)

    for u in upgrades:
        assert set(u.keys()) == {"deployment_id", "ecosystem", "package", "version"}, f"bad keys {u}"
        d, eco, pkg, ver = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        assert d in deployments, f"unknown deployment {d}"
        assert d not in frozen, f"deployment {d} is frozen on day {day}"
        assert day % 7 in deployments[d]["windows"], f"deployment {d} not in window on day {day}"
        assert (d, eco, pkg) not in used_dp, f"duplicate upgrade for {(d, eco, pkg)}"
        used_dp.add((d, eco, pkg))
        assert (eco, pkg) in inv[d], f"deployment {d} does not run {(eco, pkg)}"
        cur_v = inv[d][(eco, pkg)]
        assert ver in rel_exact.get((eco, pkg), ()), f"unreleased or non-canonical {eco} {pkg} {ver}"
        assert (eco, pkg, ver) not in yanked, f"yanked release {eco} {pkg} {ver}"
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
    """Literal Stage 3 'A starting policy', memoized for fast exact execution."""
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
    pkg_reqs_compiled = {}  # (eco, p, vk) -> tuple of (rp, lo_vk, hi_vk)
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

        found_set = None
        failed_sigs = set()
        rem_slots = slots - used_slots
        slots_full = (rem_slots <= 0)
        for neg_w, d, a, eco, p, cur_vk in active_scored:
            if (d, eco, p) in used_dp:
                continue
            if slots_full and (eco == "plain" or not shared_by_pkg.get((eco, p))):
                continue
            cur_U = u_by_dep[d][eco]
            cur_U_sig = tuple(sorted((pkg, val[0]) for pkg, val in cur_U.items())) if cur_U else ()
            sig = (eco, p, a, cur_vk, inv_eco_sig[(d, eco)], cur_U_sig, slots_full)
            if sig in failed_sigs:
                continue
            cur_U_eco = dict(cur_U_sig)
            inv_eco = dep_eco_state[d][0][eco]
            sol = find_closing_set_on_dep(
                eco, inv_eco, cur_U_eco, p, [advisories[a]["ranges"]],
                releases, reqs_vk_map, yanked,
                shared_slots, rem_slots, ver_key, minimize_upgrades=True
            )
            if sol is not None:
                found_set = (d, eco, sol)
                break
            failed_sigs.add(sig)

        if found_set is None:
            break
        add_upgrades(found_set[0], found_set[1], found_set[2])

    return result


class SimFleet:
    def __init__(self, deployments):
        self.deployments = {}
        self.inventory = {}
        self.opened = {}
        self.releases = {}
        self.release_map = {}
        self.release_requires = {}
        self.advisories = {}
        self.by_package = {}
        self.yanked = set()
        self.freezes = {}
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
            self.opened[d] = {}

    def add_release(self, eco, pkg, ver, requires=()):
        vk = version_key(eco, ver)
        rmap = self.release_map.setdefault((eco, pkg), {})
        if vk not in rmap:
            rmap[vk] = ver
            insort(self.releases.setdefault((eco, pkg), []), ver, key=lambda x: version_key(eco, x))
            self.release_requires[(eco, pkg, vk)] = list(requires) if requires else []
            self._via_cache.clear()

    def yank(self, eco, pkg, ver):
        vk = version_key(eco, ver)
        rel_ver = self.release_map[(eco, pkg)][vk]
        self.yanked.add((eco, pkg, rel_ver))

    def add_advisory(self, adv, day):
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
        }
        self.advisories[a] = rec
        self.by_package.setdefault((eco, pkg), []).append(a)
        for d in self.deployments:
            self._refresh(d, a, day)

    def mark_exploited(self, aid, day):
        self.advisories[aid]["exploited_day"] = day

    def add_freeze(self, d, lo, hi):
        self.freezes.setdefault(d, []).append((lo, hi))

    def change_deployment(self, d, criticality=None, windows=None):
        if criticality is not None:
            self.deployments[d]["criticality"] = criticality
        if windows is not None:
            self.deployments[d]["windows"] = list(windows)

    def scan(self, d, packages, day):
        new = {}
        norm = []
        for p in packages:
            eco, pkg, ver = p["ecosystem"], p["package"], p["version"]
            new[(eco, pkg)] = ver
            norm.append({"ecosystem": eco, "package": pkg, "version": ver})
        old, self.inventory[d] = self.inventory[d], new
        for key in old.keys() | new.keys():
            if old.get(key) != new.get(key):
                for a in self.by_package.get(key, ()):
                    self._refresh(d, a, day)
        norm.sort(key=lambda x: (x["ecosystem"], x["package"]))
        self.deployments[d]["packages"] = norm
        self.deployments[d]["last_scan_day"] = day
        self._via_cache.pop(d, None)

    def _refresh(self, d, a, day):
        adv = self.advisories[a]
        v = self.inventory[d].get((adv["ecosystem"], adv["package"]))
        if v and in_ranges(adv["ecosystem"], version_key(adv["ecosystem"], v), adv["ranges"]):
            self.opened[d].setdefault(a, day)
        else:
            self.opened[d].pop(a, None)

    def _get_via(self, d):
        vm = self._via_cache.get(d)
        if vm is None:
            vm = compute_via_map(
                self.deployments[d]["packages"], self.release_requires, version_key
            )
            self._via_cache[d] = vm
        return vm

    def exposures(self, day):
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
                rows.append({
                    "deployment_id": d,
                    "advisory_id": a,
                    "ecosystem": eco,
                    "package": pkg,
                    "version": self.inventory[d][(eco, pkg)],
                    "via": via_map.get((eco, pkg), []),
                    "opened_day": start,
                    "fix_by": due,
                    "exploited": adv["exploited_day"] is not None,
                    "overdue": day > due,
                })
        return rows

    def day_loss(self, day):
        total = 0
        for d, opened in self.opened.items():
            crit = self.deployments[d]["criticality"]
            sub = 0
            for a, start in opened.items():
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
            fleet.add_release(eco, pkg, ver, reqs)
        for eco, pkg, ver in ev.get("yanks", ()):
            fleet.yank(eco, pkg, ver)
        for adv in ev.get("advisories", ()):
            fleet.add_advisory(adv, day)
        for aid in ev.get("exploited", ()):
            fleet.mark_exploited(aid, day)
        for d, lo, hi in ev.get("freezes", ()):
            fleet.add_freeze(d, lo, hi)
        for d, crit, win in ev.get("changes", ()):
            fleet.change_deployment(d, crit, win)
        for d, pkgs in ev.get("scans", ()):
            fleet.scan(d, pkgs, day)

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
                new_pkgs = [
                    {"ecosystem": eco, "package": pkg, "version": ups.get((eco, pkg), ver)}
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
