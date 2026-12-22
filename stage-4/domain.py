import re
from bisect import bisect_right, insort
from functools import lru_cache

try:
    from planner import plan
except ModuleNotFoundError:
    plan = None

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
_INF = 10 ** 9


class Failure(Exception):
    def __init__(self, status, code):
        self.response = status, {"error": {"code": code, "message": code.replace("_", " ")}}


def check(ok, status=422, code="validation_failed"):
    if not ok:
        raise Failure(status, code)


def fields(obj, names):
    check(type(obj) is dict and obj.keys() == set(names.split()))


def array(value):
    check(type(value) is list)
    return value


def number(value, low=0, high=None):
    check(type(value) is int and value >= low and (high is None or value <= high))


def string(value, pattern=None):
    check(type(value) is str and value and (not pattern or re.fullmatch(pattern, value)))
    value.encode()


ID = r"[A-Za-z0-9_.:-]{1,64}"
PACKAGE = r"[a-z0-9][a-z0-9-]{0,63}"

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
            raise Failure(422, "validation_failed")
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
    check(ecosystem in ECOSYSTEMS)
    check(type(v) is str and 1 <= len(v) <= 64)
    v.encode()
    if ecosystem == "plain":
        m = _PLAIN_RE.fullmatch(v)
        check(m is not None)
        return int(m.group(1)), int(m.group(2)), int(m.group(3))
    if ecosystem == "wren":
        m = _WREN_RE.fullmatch(v)
        check(m is not None)
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        pre = m.group(4)
        if pre is None:
            return major, minor, patch, 1, ()
        parts = []
        for ident in pre.split("."):
            if _DIGITS_RE.fullmatch(ident):
                check(_NUM_RE.fullmatch(ident) is not None)
                parts.append((1, int(ident)))
            else:
                parts.append((0, ident))
        return major, minor, patch, 0, tuple(parts)
    if ecosystem == "heron":
        m = _HERON_RE.fullmatch(v)
        check(m is not None)
        epoch = int(m.group(1)) if m.group(1) is not None else 0
        rel = [int(x) for x in m.group(2).split(".")]
        rel.extend([0] * (5 - len(rel)))
        suf_rank = _HERON_SUF[m.group(3)]
        suf_num = int(m.group(4)) if m.group(4) is not None else 0
        return epoch, tuple(rel), suf_rank, suf_num
    m = _CRANE_RE.fullmatch(v)
    check(m is not None)
    epoch = int(m.group(1)) if m.group(1) is not None else 0
    up = _parse_crane_part(m.group(2))
    rev = _parse_crane_part(m.group(3) if m.group(3) is not None else "0")
    return CraneKey(epoch, up, rev)


def affected(advisory, v):
    eco = advisory["ecosystem"]
    vk = version_key(eco, v)
    return any((r["introduced"] is None or version_key(eco, r["introduced"]) <= vk)
               and (r["fixed"] is None or vk < version_key(eco, r["fixed"]))
               for r in advisory["ranges"])


def settings(body):
    if "windows" in body:
        windows = array(body["windows"])
        for w in windows:
            number(w, 0, 6)
        check(windows and len(set(windows)) == len(windows))
    if "criticality" in body:
        number(body["criticality"], 1, 5)


def _ecosystem_field(obj):
    if "ecosystem" in obj:
        eco = obj["ecosystem"]
        check(type(eco) is str and eco in ECOSYSTEMS)
        return eco
    return "plain"


def validate(op, b, adv_eco=None):
    check(type(b) is dict)
    number(b.get("day"))
    if op == "changes":
        check(set(b) in ({"day", "windows"}, {"day", "criticality"},
                         {"day", "windows", "criticality"}))
        settings(b)
    elif op == "tokens":
        string(b.get("token"))
        if "role" in b:
            fields(b, "day token role")
            check(b["role"] in ("feed", "scanner"))
        else:
            fields(b, "day token team_id")
            string(b["team_id"], ID)
    elif op == "scans":
        fields(b, "day packages")
        names = set()
        for p in array(b["packages"]):
            check(type(p) is dict)
            check({"package", "version"} <= p.keys() <= {"ecosystem", "package", "version"})
            eco = _ecosystem_field(p)
            string(p["package"], PACKAGE)
            version_key(eco, p["version"])
            key = (eco, p["package"])
            check(key not in names)
            names.add(key)
    elif op == "plans":
        fields(b, "day slots")
        number(b["slots"], 0, 1000)
    elif op == "exploited":
        check(set(b) in ({"day"}, {"day", "since"}))
        if "since" in b:
            number(b["since"], 0, b["day"])
    elif op == "amendments":
        check(set(b) in ({"day", "ranges"}, {"day", "severity"}, {"day", "ranges", "severity"}))
        if "severity" in b:
            number(b["severity"], 0, 100)
        if "ranges" in b:
            check(adv_eco is not None)
            check(1 <= len(array(b["ranges"])) <= 10)
            for r in b["ranges"]:
                fields(r, "introduced fixed")
                lo = version_key(adv_eco, r["introduced"]) if r["introduced"] is not None else None
                hi = version_key(adv_eco, r["fixed"]) if r["fixed"] is not None else None
                check(lo is None or hi is None or lo < hi)
    elif op == "withdrawal":
        fields(b, "day")
    elif op == "acceptances":
        fields(b, "day deployment_id advisory_id until")
        string(b["deployment_id"], ID)
        string(b["advisory_id"], ID)
        number(b["until"], b["day"])
    elif op == "releases":
        req = {"day", "package", "version"}
        check(req <= b.keys() <= (req | {"ecosystem", "requires"}))
        eco = _ecosystem_field(b)
        string(b["package"], PACKAGE)
        version_key(eco, b["version"])
        if "requires" in b:
            reqs = array(b["requires"])
            check(len(reqs) <= 10)
            seen = set()
            for item in reqs:
                fields(item, "package range")
                rp = item["package"]
                string(rp, PACKAGE)
                check(rp != b["package"] and rp not in seen)
                seen.add(rp)
                r = item["range"]
                fields(r, "introduced fixed")
                lo = version_key(eco, r["introduced"]) if r["introduced"] is not None else None
                hi = version_key(eco, r["fixed"]) if r["fixed"] is not None else None
                check(lo is None or hi is None or lo < hi)
    elif op == "yanks":
        check({"day", "package", "version"} <= b.keys() <= {"day", "ecosystem", "package", "version"})
        eco = _ecosystem_field(b)
        string(b["package"], PACKAGE)
        version_key(eco, b["version"])
    elif op == "freezes":
        fields(b, "day deployment_id from until")
        string(b["deployment_id"], ID)
        number(b["from"], b["day"])
        number(b["until"], b["from"])
    elif op == "advisories":
        req = {"day", "advisory_id", "package", "ranges", "severity", "likelihood"}
        check(req <= b.keys() <= (req | {"ecosystem"}))
        eco = _ecosystem_field(b)
        string(b["package"], PACKAGE)
        string(b["advisory_id"], ID)
        number(b["severity"], 0, 100)
        number(b["likelihood"], 0, 1000)
        check(1 <= len(array(b["ranges"])) <= 10)
        for r in b["ranges"]:
            fields(r, "introduced fixed")
            lo = version_key(eco, r["introduced"]) if r["introduced"] is not None else None
            hi = version_key(eco, r["fixed"]) if r["fixed"] is not None else None
            check(lo is None or hi is None or lo < hi)
    else:
        raise Failure(422, "validation_failed")


def deadline_days(s):
    return 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180


def weight(e, deployments, advisories):
    return (deployments[e["deployment_id"]]["criticality"]
            * advisories[e["advisory_id"]]["severity"]
            * (10 if e["exploited"] else 1) * (5 if e["overdue"] else 1))


def compute_via(inventory, release_reqs, ver_key=version_key):
    by_eco = {}
    for (eco, pkg), ver in inventory.items():
        by_eco.setdefault(eco, {})[pkg] = ver
    via_map = {}
    for eco, pkgs in by_eco.items():
        adj = {p: [] for p in pkgs}
        indeg = {p: 0 for p in pkgs}
        for p, ver in pkgs.items():
            vk = ver_key(eco, ver)
            for req in release_reqs.get((eco, p, vk), ()):
                q = req["package"]
                if q in pkgs:
                    adj[p].append(q)
                    indeg[q] += 1
        reach = {p: [] for p in pkgs}
        for top in sorted(p for p, deg in indeg.items() if deg == 0):
            seen = {top}
            stack = [top]
            while stack:
                u = stack.pop()
                reach[u].append(top)
                for w in adj[u]:
                    if w not in seen:
                        seen.add(w)
                        stack.append(w)
        for p in pkgs:
            via_map[(eco, p)] = reach[p]
    return via_map


def _in_range(vk, lo, hi):
    return (lo is None or lo <= vk) and (hi is None or vk < hi)


def reference(day, slots, deployments, releases, advisories, exposures,
              yanked, frozen, ver_key=version_key, release_reqs=None):
    exposures = [e for e in exposures if e.get("accepted_until") is None]
    if slots <= 0 or not exposures:
        return []
    release_reqs = release_reqs or {}

    parsed_reqs = {}
    for (eco, pkg, vk), reqs in release_reqs.items():
        if reqs:
            parsed_reqs[(eco, pkg, vk)] = tuple(
                (r["package"],
                 ver_key(eco, r["range"]["introduced"]) if r["range"]["introduced"] is not None else None,
                 ver_key(eco, r["range"]["fixed"]) if r["range"]["fixed"] is not None else None)
                for r in reqs
            )

    adv_ranges = {}
    for a, adv in advisories.items():
        eco = adv["ecosystem"]
        adv_ranges[a] = tuple(
            (ver_key(eco, r["introduced"]) if r["introduced"] is not None else None,
             ver_key(eco, r["fixed"]) if r["fixed"] is not None else None)
            for r in adv["ranges"]
        )

    def closes_adv(a, vk):
        return not any(_in_range(vk, lo, hi) for lo, hi in adv_ranges[a])

    eligible_exps = [
        e for e in sorted(
            exposures,
            key=lambda x: (-weight(x, deployments, advisories), x["deployment_id"], x["advisory_id"])
        )
        if e["deployment_id"] not in frozen and day % 7 in deployments[e["deployment_id"]]["windows"]
    ]
    if not eligible_exps:
        return []

    dep_eco_vk = {}
    dep_eco_cur = {}
    rev_reqs = {}
    for e in eligible_exps:
        d = e["deployment_id"]
        if d not in dep_eco_vk:
            by_eco_vk = {}
            by_eco_cur = {}
            by_eco_rev = {}
            for item in deployments[d]["packages"]:
                eco, pkg, ver = item["ecosystem"], item["package"], item["version"]
                vk = ver_key(eco, ver)
                by_eco_vk.setdefault(eco, {})[pkg] = vk
                by_eco_cur.setdefault(eco, {})[pkg] = vk
            for eco, vk_map in by_eco_vk.items():
                rev = {}
                for r_pkg, r_vk in vk_map.items():
                    for q, lo, hi in parsed_reqs.get((eco, r_pkg, r_vk), ()):
                        if q in vk_map:
                            rev.setdefault(q, {})[r_pkg] = (lo, hi)
                by_eco_rev[eco] = rev
            dep_eco_vk[d] = by_eco_vk
            dep_eco_cur[d] = by_eco_cur
            rev_reqs[d] = by_eco_rev

    rel_cands = {}
    rel_vks_only = {}
    for e in eligible_exps:
        ep = (e["ecosystem"], e["package"])
        if ep not in rel_cands:
            eco, p = ep
            lst = []
            vks = []
            for v in releases.get(ep, ()):
                if (eco, p, v) not in yanked:
                    vk = ver_key(eco, v)
                    lst.append((v, vk))
                    vks.append(vk)
            rel_cands[ep] = lst
            rel_vks_only[ep] = vks

    closing_cache = {}

    def get_closing(a, eco, p, cur_vk):
        ckey = (a, cur_vk)
        res = closing_cache.get(ckey)
        if res is None:
            lst = rel_cands[(eco, p)]
            idx = bisect_right(rel_vks_only[(eco, p)], cur_vk)
            ranges = adv_ranges[a]
            res = tuple(
                (v, vk) for v, vk in lst[idx:]
                if not any((lo is None or lo <= vk) and (hi is None or vk < hi) for lo, hi in ranges)
            )
            closing_cache[ckey] = res
        return res

    plan_by_dep = {d: {} for d in dep_eco_vk}
    plan_vk_by_dep = {d: {} for d in dep_eco_vk}
    used_slots = 0
    shared_by_pkg = {}

    def rule3_single(d, eco, p, vk):
        vk_map = dep_eco_vk[d][eco]
        for q, lo, hi in parsed_reqs.get((eco, p, vk), ()):
            q_vk = vk_map.get(q)
            if q_vk is None or not _in_range(q_vk, lo, hi):
                return False
        inc = rev_reqs[d][eco].get(p)
        if inc:
            for r_pkg, (lo, hi) in inc.items():
                if r_pkg != p and not _in_range(vk, lo, hi):
                    return False
        return True

    def add_upgrade(d, eco, p, ver, vk):
        nonlocal used_slots
        if eco == "plain":
            used_slots += 1
        else:
            s = shared_by_pkg.setdefault((eco, p), set())
            if ver not in s:
                used_slots += 1
                s.add(ver)
        old_vk = dep_eco_vk[d][eco][p]
        rev = rev_reqs[d][eco]
        for q, _, _ in parsed_reqs.get((eco, p, old_vk), ()):
            if q in rev:
                rev[q].pop(p, None)
        for q, lo, hi in parsed_reqs.get((eco, p, vk), ()):
            if q in dep_eco_vk[d][eco]:
                rev.setdefault(q, {})[p] = (lo, hi)
        dep_eco_vk[d][eco][p] = vk
        plan_by_dep[d][(eco, p)] = ver
        plan_vk_by_dep[d][(eco, p)] = vk

    has_reqs = bool(parsed_reqs)

    def single_upgrade_walk():
        added_any = False
        dirty_dep_eco = None
        dirty_shared = None
        while True:
            added_pass = False
            next_dirty_dep_eco = set()
            next_dirty_shared = set()
            for e in eligible_exps:
                d, eco, p, a = e["deployment_id"], e["ecosystem"], e["package"], e["advisory_id"]
                if (eco, p) in plan_by_dep[d]:
                    continue
                if dirty_dep_eco is not None and (d, eco) not in dirty_dep_eco and (eco, p) not in dirty_shared:
                    continue
                full_slots = used_slots >= slots
                if full_slots:
                    if eco == "plain":
                        continue
                    shared_set = shared_by_pkg.get((eco, p))
                    if not shared_set:
                        continue
                else:
                    shared_set = shared_by_pkg.get((eco, p)) if eco != "plain" else None

                cur_vk = dep_eco_cur[d][eco][p]
                cands = get_closing(a, eco, p, cur_vk)
                if not cands:
                    continue
                chosen = None
                if not has_reqs:
                    if not full_slots:
                        chosen = cands[0]
                    else:
                        for v, vk in cands:
                            if v in shared_set:
                                chosen = (v, vk)
                                break
                else:
                    for v, vk in cands:
                        if full_slots and v not in shared_set:
                            continue
                        if rule3_single(d, eco, p, vk):
                            chosen = (v, vk)
                            break
                if chosen is not None:
                    prev_shared_len = len(shared_by_pkg.get((eco, p), ())) if eco != "plain" else 0
                    add_upgrade(d, eco, p, chosen[0], chosen[1])
                    added_pass = True
                    added_any = True
                    next_dirty_dep_eco.add((d, eco))
                    if eco != "plain" and len(shared_by_pkg.get((eco, p), ())) > prev_shared_len:
                        next_dirty_shared.add((eco, p))
            if not added_pass:
                break
            dirty_dep_eco = next_dirty_dep_eco
            dirty_shared = next_dirty_shared
        return added_any

    def find_min_set(d, eco, target_p, adv_id):
        vk_map = dep_eco_vk[d][eco]
        fixed_pkgs = {pkg: vk for (ec, pkg), vk in plan_vk_by_dep[d].items() if ec == eco}
        all_pkgs = set(vk_map)
        cur_vk_map = dep_eco_cur[d][eco]
        rem_slots_total = slots - used_slots

        endpoints = {pkg: set() for pkg in all_pkgs}
        for r in all_pkgs:
            r_cur_vk = cur_vk_map[r]
            if r in fixed_pkgs:
                rel_vks = [fixed_pkgs[r]]
            else:
                rel_vks = [r_cur_vk] + [
                    vk for _, vk in rel_cands.get((eco, r), ())
                    if vk > r_cur_vk
                ]
                if len(rel_vks) == 1 and (eco, r) not in rel_cands:
                    rel_vks = [r_cur_vk] + [
                        ver_key(eco, v) for v in releases.get((eco, r), ())
                        if (eco, r, v) not in yanked and ver_key(eco, v) > r_cur_vk
                    ]
            for r_vk in rel_vks:
                for q, lo, hi in parsed_reqs.get((eco, r, r_vk), ()):
                    if q in endpoints:
                        if lo is not None:
                            endpoints[q].add(lo)
                        if hi is not None:
                            endpoints[q].add(hi)

        ep_sorted = {pkg: sorted(eps) for pkg, eps in endpoints.items()}
        shared_set_for = {pkg: shared_by_pkg.get((eco, pkg), set()) for pkg in all_pkgs}

        def candidates_for(pkg, must_close_adv=None):
            c_vk = cur_vk_map[pkg]
            eps = ep_sorted[pkg]
            shared_s = shared_set_for[pkg]
            seen_sig = set()
            out = []
            if must_close_adv is not None:
                source = get_closing(must_close_adv, eco, pkg, c_vk)
            elif (eco, pkg) in rel_cands:
                idx = bisect_right(rel_vks_only[(eco, pkg)], c_vk)
                source = rel_cands[(eco, pkg)][idx:]
            else:
                source = [
                    (v, ver_key(eco, v)) for v in releases.get((eco, pkg), ())
                    if (eco, pkg, v) not in yanked and ver_key(eco, v) > c_vk
                ]
            for v, vk in source:
                raw_reqs = parsed_reqs.get((eco, pkg, vk), ())
                missing = False
                filtered_reqs = []
                for q, lo, hi in raw_reqs:
                    if q not in all_pkgs:
                        missing = True
                        break
                    filtered_reqs.append((q, lo, hi))
                if missing:
                    continue
                bucket = bisect_right(eps, vk)
                in_sh = 1 if (eco != "plain" and v in shared_s) else 0
                sig = (in_sh, bucket, tuple(filtered_reqs))
                if sig not in seen_sig:
                    seen_sig.add(sig)
                    cost = 0 if in_sh else 1
                    out.append((v, vk, tuple(filtered_reqs), cost))
            out.sort(key=lambda x: (x[3], x[1]))
            return out

        cand_cache = {}

        def get_cands(pkg):
            if pkg not in cand_cache:
                cand_cache[pkg] = candidates_for(pkg, adv_id if pkg == target_p else None)
            return cand_cache[pkg]

        target_cands = get_cands(target_p)
        if not target_cands:
            return None

        max_add = len(all_pkgs) - len(fixed_pkgs)
        if eco == "plain":
            max_add = min(max_add, rem_slots_total)
        if max_add <= 0:
            return None

        def solve(assigned_vk, assigned_reqs, added_list, rem_k, rem_sl):
            u_pkgs = set(fixed_pkgs) | {item[0] for item in added_list}
            forced_bounds = {}
            forced_from = set()

            for u in u_pkgs:
                u_reqs = assigned_reqs[u] if u in assigned_reqs else parsed_reqs.get((eco, u, assigned_vk[u]), ())
                for q, lo, hi in u_reqs:
                    if q not in assigned_vk:
                        return None
                    if q in u_pkgs:
                        if not _in_range(assigned_vk[q], lo, hi):
                            return None
                    else:
                        if not _in_range(assigned_vk[q], lo, hi):
                            forced_bounds.setdefault(q, []).append((lo, hi))

            for r in all_pkgs - u_pkgs:
                for q, lo, hi in parsed_reqs.get((eco, r, assigned_vk[r]), ()):
                    if q in u_pkgs and not _in_range(assigned_vk[q], lo, hi):
                        forced_from.add(r)
                        break

            forced = set(forced_bounds) | forced_from
            if not forced:
                return list(added_list)
            if len(forced) > rem_k:
                return None
            if eco == "plain" and len(forced) > rem_sl:
                return None

            best_pkg = None
            best_opts = None
            for fpkg in forced:
                bounds = forced_bounds.get(fpkg, ())
                opts = []
                for v, vk, f_reqs, cost in get_cands(fpkg):
                    if cost > rem_sl:
                        continue
                    if bounds and not all(_in_range(vk, lo, hi) for lo, hi in bounds):
                        continue
                    ok = True
                    for q, lo, hi in f_reqs:
                        if q in u_pkgs and not _in_range(assigned_vk[q], lo, hi):
                            ok = False
                            break
                    if not ok:
                        continue
                    for u in u_pkgs:
                        u_reqs = assigned_reqs[u] if u in assigned_reqs else parsed_reqs.get((eco, u, assigned_vk[u]), ())
                        for q, lo, hi in u_reqs:
                            if q == fpkg and not _in_range(vk, lo, hi):
                                ok = False
                                break
                        if not ok:
                            break
                    if ok:
                        opts.append((v, vk, f_reqs, cost))
                if not opts:
                    return None
                if best_opts is None or len(opts) < len(best_opts):
                    best_pkg = fpkg
                    best_opts = opts
                    if len(best_opts) == 1:
                        break

            for v, vk, f_reqs, cost in best_opts:
                old_vk = assigned_vk[best_pkg]
                assigned_vk[best_pkg] = vk
                assigned_reqs[best_pkg] = f_reqs
                added_list.append((best_pkg, v, vk))
                res = solve(assigned_vk, assigned_reqs, added_list, rem_k - 1, rem_sl - cost)
                if res is not None:
                    return res
                added_list.pop()
                del assigned_reqs[best_pkg]
                assigned_vk[best_pkg] = old_vk
            return None

        base_vk = dict(vk_map)
        for k in range(1, max_add + 1):
            for v, vk, f_reqs, cost in target_cands:
                if cost > rem_slots_total:
                    continue
                assigned_vk = dict(base_vk)
                assigned_vk[target_p] = vk
                assigned_reqs = {target_p: f_reqs}
                res = solve(assigned_vk, assigned_reqs, [(target_p, v, vk)], k - 1, rem_slots_total - cost)
                if res is not None:
                    return res
        return None

    while True:
        single_upgrade_walk()
        if not has_reqs:
            break
        found_multi = False
        for e in eligible_exps:
            d, eco, p, a = e["deployment_id"], e["ecosystem"], e["package"], e["advisory_id"]
            if (eco, p) in plan_by_dep[d]:
                continue
            if used_slots >= slots and (eco == "plain" or not shared_by_pkg.get((eco, p))):
                continue
            if closes_adv(a, dep_eco_vk[d][eco][p]):
                continue
            if not get_closing(a, eco, p, dep_eco_cur[d][eco][p]):
                continue
            sol = find_min_set(d, eco, p, a)
            if sol:
                for pkg, ver, vk in sol:
                    add_upgrade(d, eco, pkg, ver, vk)
                found_multi = True
                break
        if not found_multi:
            break

    result = []
    for d in sorted(plan_by_dep):
        for (eco, p) in sorted(plan_by_dep[d]):
            result.append({"deployment_id": d, "ecosystem": eco, "package": p,
                           "version": plan_by_dep[d][(eco, p)]})
    return result


def _parse_ranges(eco, ranges):
    return tuple(
        (version_key(eco, r["introduced"]) if r["introduced"] is not None else None,
         version_key(eco, r["fixed"]) if r["fixed"] is not None else None)
        for r in ranges
    )


def _affected_vk(parsed_ranges, vk):
    return any((lo is None or lo <= vk) and (hi is None or vk < hi) for lo, hi in parsed_ranges)


def _compute_intervals(scans, advs, ep):
    intervals = []
    i, j = 0, 0
    ns, na = len(scans), len(advs)
    cur_vk = None
    cur_ranges = ()
    cur_active = False
    is_open = False
    open_day = 0
    while i < ns or j < na:
        if j == na or (i < ns and (scans[i][0], scans[i][1]) < (advs[j][0], advs[j][1])):
            m_day = scans[i][0]
            cur_vk = scans[i][3].get(ep)
            i += 1
        else:
            m_day = advs[j][0]
            cur_ranges = advs[j][2]
            cur_active = advs[j][4]
            j += 1
        holds = (cur_vk is not None) and cur_active and _affected_vk(cur_ranges, cur_vk)
        if holds:
            if not is_open:
                is_open = True
                open_day = m_day
        else:
            if is_open:
                is_open = False
                if m_day > open_day:
                    intervals.append((open_day, m_day))
    if is_open:
        intervals.append((open_day, _INF))
    return intervals


class Fleet:
    def __init__(self, seed=None):
        self.day = 0
        self.seq = 0
        self.min_as_of = 0
        self.min_scan_day = 0
        self.min_known_day = 0
        self.known_prefix_seq = {}
        self._summary = None
        self._summary_cache = {}
        self._known_summary_cache = {}
        self.tokens, self.deployments, self.advisories = {}, {}, {}
        self.adv_hist, self.adv_exploited = {}, {}
        self.releases, self.release_map, self.release_reqs = {}, {}, {}
        self.yanked, self.freezes, self.acceptances, self.acceptances_by_dep = set(), {}, {}, {}
        self.inventory, self.inventory_vk, self.opened, self.by_package = {}, {}, {}, {}
        self.intervals = {}
        self.dep_settings_hist, self.dep_scans = {}, {}
        self.dep_late_scans, self.dep_touched_pkgs = {}, {}
        self.via_now = {}
        self.planned, self.history, self.replies = set(), set(), {}
        if seed is None:
            return
        fields(seed, "teams deployments feed_token scanner_token ops_token")
        for role in ("feed", "scanner", "ops"):
            self.assign(role, seed[role + "_token"])
        ids = set()
        for t in array(seed["teams"]):
            fields(t, "team_id token")
            tid = t["team_id"]
            string(tid, ID)
            check(tid not in ids)
            ids.add(tid)
            self.assign("team/" + tid, t["token"])
        for dep in array(seed["deployments"]):
            fields(dep, "team_id deployment_id windows criticality")
            settings(dep)
            d = dep["deployment_id"]
            string(d, ID)
            string(dep["team_id"], ID)
            check(dep["team_id"] in ids and d not in self.deployments and d not in ids)
            self.deployments[d] = dict(dep, packages=[], last_scan_day=None)
            self.inventory[d], self.inventory_vk[d], self.opened[d] = {}, {}, {}
            self.intervals[d] = {}
            self.via_now[d] = {}
            self.dep_settings_hist[d] = [(0, dep["criticality"], list(dep["windows"]))]
            self.dep_scans[d] = []
            self.dep_late_scans[d] = []
            self.dep_touched_pkgs[d] = set()

    def assign(self, caller, token):
        string(token)
        check(token not in self.history)
        self.history.add(token)
        self.tokens[token] = caller

    def _forward_refresh(self, d, a, day, parsed_ranges=None):
        adv = self.advisories[a]
        vk = self.inventory_vk[d].get((adv["ecosystem"], adv["package"]))
        if parsed_ranges is None:
            parsed_ranges = self.adv_hist[a][-1][2]
        if vk is not None and adv["withdrawn_day"] is None and _affected_vk(parsed_ranges, vk):
            if a not in self.opened[d]:
                self.opened[d][a] = day
                self.intervals[d].setdefault(a, []).append((day, _INF))
        else:
            if a in self.opened[d]:
                self.opened[d].pop(a)
                ivals = self.intervals[d][a]
                if ivals[-1][0] == day:
                    ivals.pop()
                    if not ivals:
                        del self.intervals[d][a]
                else:
                    ivals[-1] = (ivals[-1][0], day)

    def _adv_state_at(self, a, target_day, max_seq=None):
        hist = self.adv_hist[a]
        lo, hi = 0, len(hist)
        while lo < hi:
            mid = (lo + hi) // 2
            if hist[mid][0] <= target_day:
                lo = mid + 1
            else:
                hi = mid
        idx = lo - 1
        while idx >= 0 and max_seq is not None and hist[idx][1] > max_seq:
            idx -= 1
        if idx < 0:
            return None
        return hist[idx]  # (day, seq, parsed_ranges, severity, active)

    def _accepted_until(self, d, a, target_day, max_seq=None):
        dep_acc = self.acceptances_by_dep.get(d)
        if not dep_acc:
            return None
        accs = dep_acc.get(a)
        if not accs:
            return None
        best = None
        for seq, frm, unt in accs:
            if max_seq is not None and seq > max_seq:
                break
            if frm <= target_day <= unt:
                if best is None or unt > best:
                    best = unt
        return best

    def settings_at(self, d, as_of):
        hist = self.dep_settings_hist[d]
        lo, hi = 0, len(hist)
        while lo < hi:
            mid = (lo + hi) // 2
            if hist[mid][0] <= as_of:
                lo = mid + 1
            else:
                hi = mid
        _, crit, wins = hist[max(0, lo - 1)]
        return crit, list(wins)

    def scan_at(self, d, as_of, max_seq=None):
        hist = self.dep_scans[d]
        if not hist:
            return None
        lo, hi = 0, len(hist)
        while lo < hi:
            mid = (lo + hi) // 2
            if hist[mid][0] <= as_of:
                lo = mid + 1
            else:
                hi = mid
        idx = lo - 1
        while idx >= 0 and max_seq is not None and hist[idx][1] > max_seq:
            idx -= 1
        if idx < 0:
            return None
        return hist[idx]  # (day, seq, norm_pkgs, inv_vk, inv_raw, via_map)

    def deployment_at(self, d, as_of=None):
        if as_of is None or as_of == self.day:
            return self.deployments[d]
        dep = self.deployments[d]
        crit, wins = self.settings_at(d, as_of)
        scan = self.scan_at(d, as_of)
        if scan is None:
            scan_day, norm_pkgs = None, []
        else:
            scan_day, _, norm_pkgs, _, _, _ = scan
        return {
            "deployment_id": d,
            "team_id": dep["team_id"],
            "criticality": crit,
            "windows": wins,
            "packages": norm_pkgs,
            "last_scan_day": scan_day,
        }

    def _dep_intervals_at(self, d, target_day, max_seq, adv_info):
        if max_seq is None or not any(s > max_seq and sd <= target_day for s, sd in self.dep_late_scans[d]):
            return self.intervals[d]
        scans_d = [s for s in self.dep_scans[d] if s[0] <= target_day and s[1] <= max_seq]
        if not scans_d:
            return {}
        cur_inv_vk = scans_d[-1][3]
        out = {}
        for ep in cur_inv_vk:
            for a in self.by_package.get(ep, ()):
                if a not in adv_info:
                    continue
                adv_h = [e for e in self.adv_hist[a] if e[0] <= target_day and e[1] <= max_seq]
                ivals = _compute_intervals(scans_d, adv_h, ep)
                if ivals:
                    out[a] = ivals
        return out

    def exposures(self, day, caller="ops", selected=None, ecosystem=None, after=("", ""), as_of=None, known=None):
        target_day = day if as_of is None else as_of
        max_seq = None if (known is None or known == self.day) else self.known_prefix_seq[known]
        acc_by_dep = self.acceptances_by_dep

        if max_seq is None and (as_of is None or as_of == self.day):
            adv_meta = {}
            for a, adv in self.advisories.items():
                eco = adv["ecosystem"]
                if ecosystem is not None and eco != ecosystem:
                    continue
                p = adv["package"]
                adv_meta[a] = ((eco, p), eco, p, deadline_days(adv["severity"]), adv["exploited_day"] is not None)
            adv_items = sorted(adv_meta.items())
            after_d, after_a = after
            for d in sorted(self.deployments):
                if d < after_d:
                    continue
                if selected is not None and selected != d:
                    continue
                dep = self.deployments[d]
                if caller != "ops" and caller != "team/" + dep["team_id"]:
                    continue
                opened_d = self.opened[d]
                if not opened_d:
                    continue
                via_d = self.via_now[d]
                inv_d = self.inventory[d]
                dep_acc = acc_by_dep.get(d) if acc_by_dep else None
                check_after = (d == after_d)
                if len(opened_d) > 32:
                    for a, (ep, eco, p, dl, flagged) in adv_items:
                        if check_after and a <= after_a:
                            continue
                        start = opened_d.get(a)
                        if start is None:
                            continue
                        due = start + dl
                        acc_u = None
                        if dep_acc is not None:
                            accs = dep_acc.get(a)
                            if accs is not None:
                                for _, frm, unt in accs:
                                    if frm <= target_day <= unt and (acc_u is None or unt > acc_u):
                                        acc_u = unt
                        yield {
                            "deployment_id": d,
                            "advisory_id": a,
                            "ecosystem": eco,
                            "package": p,
                            "version": inv_d[ep],
                            "via": via_d[ep],
                            "opened_day": start,
                            "fix_by": due,
                            "exploited": flagged,
                            "overdue": (acc_u is None) and (target_day > due),
                            "accepted_until": acc_u,
                        }
                else:
                    for a in sorted(opened_d):
                        if check_after and a <= after_a:
                            continue
                        meta = adv_meta.get(a)
                        if meta is None:
                            continue
                        ep, eco, p, dl, flagged = meta
                        start = opened_d[a]
                        due = start + dl
                        acc_u = None
                        if dep_acc is not None:
                            accs = dep_acc.get(a)
                            if accs is not None:
                                for _, frm, unt in accs:
                                    if frm <= target_day <= unt and (acc_u is None or unt > acc_u):
                                        acc_u = unt
                        yield {
                            "deployment_id": d,
                            "advisory_id": a,
                            "ecosystem": eco,
                            "package": p,
                            "version": inv_d[ep],
                            "via": via_d[ep],
                            "opened_day": start,
                            "fix_by": due,
                            "exploited": flagged,
                            "overdue": (acc_u is None) and (target_day > due),
                            "accepted_until": acc_u,
                        }
            return

        adv_info = {}
        for a, adv in self.advisories.items():
            eco = adv["ecosystem"]
            if ecosystem is not None and eco != ecosystem:
                continue
            st = self._adv_state_at(a, target_day, max_seq)
            if st is None or not st[4]:
                continue
            sev = st[3]
            exp_info = self.adv_exploited.get(a)
            flagged = exp_info is not None and (max_seq is None or exp_info[0] <= max_seq) and exp_info[1] <= target_day
            adv_info[a] = (eco, adv["package"], deadline_days(sev), flagged)

        after_d, after_a = after
        for d in sorted(self.deployments):
            if d < after_d:
                continue
            dep = self.deployments[d]
            if selected is not None and selected != d:
                continue
            if caller != "ops" and caller != "team/" + dep["team_id"]:
                continue
            scan = self.scan_at(d, target_day, max_seq)
            if scan is None:
                continue
            _, _, _, _, inv_raw, via_d = scan
            ivals_d = self._dep_intervals_at(d, target_day, max_seq, adv_info)
            dep_acc = acc_by_dep.get(d) if acc_by_dep else None
            check_after = (d == after_d)
            for a in sorted(ivals_d):
                if check_after and a <= after_a:
                    continue
                meta = adv_info.get(a)
                if meta is None:
                    continue
                open_d = None
                for o, c in ivals_d[a]:
                    if o <= target_day < c:
                        open_d = o
                        break
                if open_d is None:
                    continue
                eco, p, dl, flagged = meta
                due = open_d + dl
                acc_u = None
                if dep_acc is not None:
                    accs = dep_acc.get(a)
                    if accs is not None:
                        for s_seq, frm, unt in accs:
                            if max_seq is not None and s_seq > max_seq:
                                break
                            if frm <= target_day <= unt and (acc_u is None or unt > acc_u):
                                acc_u = unt
                yield {
                    "deployment_id": d,
                    "advisory_id": a,
                    "ecosystem": eco,
                    "package": p,
                    "version": inv_raw[(eco, p)],
                    "via": via_d[(eco, p)],
                    "opened_day": open_d,
                    "fix_by": due,
                    "exploited": flagged,
                    "overdue": (acc_u is None) and (target_day > due),
                    "accepted_until": acc_u,
                }

    def summary(self, as_of=None, known=None):
        max_seq = None if (known is None or known == self.day) else self.known_prefix_seq[known]
        acc_by_dep = self.acceptances_by_dep
        if max_seq is None and (as_of is None or as_of == self.day):
            if self._summary is not None:
                return self._summary
            factors = {}
            for a, adv in self.advisories.items():
                flagged = adv["exploited_day"] is not None
                severity = adv["severity"]
                factors[a] = self.day - deadline_days(severity), flagged, severity * (10 if flagged else 1)
            total = overdue = exploited = risk = 0
            cur_day = self.day
            for d, opened in self.opened.items():
                total += len(opened)
                subtotal = 0
                dep_acc = acc_by_dep.get(d) if acc_by_dep else None
                if dep_acc is None:
                    for a, start in opened.items():
                        cutoff, flagged, base = factors[a]
                        late = start < cutoff
                        overdue += late
                        exploited += flagged
                        subtotal += base * (5 if late else 1)
                else:
                    for a, start in opened.items():
                        cutoff, flagged, base = factors[a]
                        exploited += flagged
                        accs = dep_acc.get(a)
                        if accs is not None and any(frm <= cur_day <= unt for _, frm, unt in accs):
                            continue
                        late = start < cutoff
                        overdue += late
                        subtotal += base * (5 if late else 1)
                risk += subtotal * self.deployments[d]["criticality"]
            self._summary = dict(day=self.day, open_exposures=total, overdue=overdue,
                                 exploited_open=exploited, risk=risk)
            return self._summary

        target_day = self.day if as_of is None else as_of
        if max_seq is None:
            cached = self._summary_cache.get(target_day)
        else:
            cached = self._known_summary_cache.get((target_day, max_seq))
        if cached is not None:
            return cached

        adv_info = {}
        for a in self.advisories:
            st = self._adv_state_at(a, target_day, max_seq)
            if st is None or not st[4]:
                continue
            sev = st[3]
            exp_info = self.adv_exploited.get(a)
            flagged = exp_info is not None and (max_seq is None or exp_info[0] <= max_seq) and exp_info[1] <= target_day
            adv_info[a] = (target_day - deadline_days(sev), flagged, sev * (10 if flagged else 1))

        total = overdue = exploited = risk = 0
        for d in self.deployments:
            ivals_d = self._dep_intervals_at(d, target_day, max_seq, adv_info)
            if not ivals_d:
                continue
            crit = self.settings_at(d, target_day)[0]
            subtotal = 0
            dep_acc = acc_by_dep.get(d) if acc_by_dep else None
            for a, ivals in ivals_d.items():
                info = adv_info.get(a)
                if info is None:
                    continue
                for o, c in ivals:
                    if o <= target_day < c:
                        total += 1
                        cutoff, flagged, base = info
                        exploited += flagged
                        if dep_acc is not None:
                            accs = dep_acc.get(a)
                            if accs is not None and any((max_seq is None or sq <= max_seq) and frm <= target_day <= unt for sq, frm, unt in accs):
                                break
                        late = o < cutoff
                        overdue += late
                        subtotal += base * (5 if late else 1)
                        break
            risk += subtotal * crit
        res = dict(day=target_day, open_exposures=total, overdue=overdue,
                   exploited_open=exploited, risk=risk)
        if max_seq is None:
            self._summary_cache[target_day] = res
        else:
            self._known_summary_cache[(target_day, max_seq)] = res
        return res

    def _begin_accept(self, day):
        if day > self.day:
            for k in range(self.day, day):
                self.known_prefix_seq[k] = self.seq
            self.day = day
        self.seq += 1
        return self.seq

    def _invalidate_summary(self, dirty_from):
        self._summary = None
        for k in [d for d in self._summary_cache if d >= dirty_from]:
            del self._summary_cache[k]

    def apply(self, op, ident, b, saved=None, caller="ops"):
        day = b["day"]
        if op == "scans":
            check(day >= max(self.min_scan_day, self.day - 14), 409, "stale_time")
        else:
            check(day >= self.day, 409, "stale_time")

        if op == "tokens":
            target = b["role"] if "role" in b else "team/" + b["team_id"]
            old = next((k for k, v in self.tokens.items() if v == target), None)
            check(old, 404, "not_found")
            check(b["token"] not in self.history, 409, "token_taken")
            self._begin_accept(day)
            self._invalidate_summary(day)
            self.assign(target, b["token"])
            del self.tokens[old]
            return 200, {"token": {k: v for k, v in b.items() if k != "token"}}

        if op == "releases":
            eco = b.get("ecosystem", "plain")
            pkg = b["package"]
            ver = b["version"]
            reqs = b.get("requires", [])
            vk = version_key(eco, ver)
            rmap = self.release_map.setdefault((eco, pkg), {})
            check(vk not in rmap, 409, "already_released")
            self._begin_accept(day)
            self._invalidate_summary(day)
            rmap[vk] = ver
            self.release_reqs[(eco, pkg, vk)] = reqs
            versions = self.releases.setdefault((eco, pkg), [])
            insort(versions, ver, key=lambda x: version_key(eco, x))
            return 201, {"release": {"ecosystem": eco, "package": pkg, "version": ver,
                                     "day": day, "requires": reqs}}

        if op == "yanks":
            eco = b.get("ecosystem", "plain")
            pkg = b["package"]
            vk = version_key(eco, b["version"])
            rmap = self.release_map.get((eco, pkg), {})
            check(vk in rmap, 409, "unknown_release")
            released_ver = rmap[vk]
            ykey = (eco, pkg, released_ver)
            check(ykey not in self.yanked, 409, "already_yanked")
            self._begin_accept(day)
            self._invalidate_summary(day)
            self.yanked.add(ykey)
            return 200, {"yank": {"ecosystem": eco, "package": pkg, "version": released_ver, "day": day}}

        if op == "advisories":
            a, eco, p = b["advisory_id"], b.get("ecosystem", "plain"), b["package"]
            check(a not in self.advisories, 409, "already_exists")
            parsed_ranges = _parse_ranges(eco, b["ranges"])
            seq = self._begin_accept(day)
            self._invalidate_summary(day)
            adv = {
                "advisory_id": a,
                "ecosystem": eco,
                "package": p,
                "ranges": b["ranges"],
                "severity": b["severity"],
                "likelihood": b["likelihood"],
                "published_day": day,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
            }
            self.advisories[a] = adv
            self.adv_hist[a] = [(day, seq, parsed_ranges, b["severity"], True)]
            self.by_package.setdefault((eco, p), []).append(a)
            for d in self.deployments:
                if (eco, p) in self.inventory_vk[d]:
                    self._forward_refresh(d, a, day, parsed_ranges)
            return 201, {"advisory": adv}

        if op == "amendments":
            adv = self.advisories[ident]
            check(adv["withdrawn_day"] is None, 409, "withdrawn")
            eco = adv["ecosystem"]
            if "ranges" in b:
                parsed_ranges = _parse_ranges(eco, b["ranges"])
            else:
                parsed_ranges = self.adv_hist[ident][-1][2]
            seq = self._begin_accept(day)
            self._invalidate_summary(day)
            if "ranges" in b:
                adv["ranges"] = b["ranges"]
            if "severity" in b:
                adv["severity"] = b["severity"]
            adv["amended_day"] = day
            self.adv_hist[ident].append((day, seq, parsed_ranges, adv["severity"], True))
            if "ranges" in b:
                ep = (eco, adv["package"])
                for d in self.deployments:
                    if ep in self.inventory_vk[d] or ident in self.opened[d]:
                        self._forward_refresh(d, ident, day, parsed_ranges)
            return 200, {"advisory": adv}

        if op == "withdrawal":
            adv = self.advisories[ident]
            check(adv["withdrawn_day"] is None, 409, "withdrawn")
            seq = self._begin_accept(day)
            self._invalidate_summary(day)
            adv["withdrawn_day"] = day
            last_ranges = self.adv_hist[ident][-1][2]
            self.adv_hist[ident].append((day, seq, last_ranges, adv["severity"], False))
            for d in self.deployments:
                if ident in self.opened[d]:
                    self.opened[d].pop(ident)
                    ivals = self.intervals[d][ident]
                    if ivals[-1][0] == day:
                        ivals.pop()
                        if not ivals:
                            del self.intervals[d][ident]
                    else:
                        ivals[-1] = (ivals[-1][0], day)
            return 200, {"advisory": adv}

        if op == "exploited":
            adv = self.advisories[ident]
            check(adv["withdrawn_day"] is None, 409, "withdrawn")
            check(adv["exploited_day"] is None, 409, "already_exploited")
            since = b.get("since", day)
            check(since >= adv["published_day"], 409, "before_publication")
            seq = self._begin_accept(day)
            self._invalidate_summary(since)
            adv["exploited_day"] = since
            self.adv_exploited[ident] = (seq, since)
            return 200, {"advisory": adv}

        if op == "freezes":
            d = b["deployment_id"]
            dep = self.deployments.get(d)
            check(dep and (caller == "ops" or caller == "team/" + dep["team_id"]), 404, "not_found")
            self._begin_accept(day)
            self._invalidate_summary(day)
            self.freezes.setdefault(d, []).append((b["from"], b["until"]))
            return 201, {"freeze": {"deployment_id": d, "from": b["from"], "until": b["until"], "day": day}}

        if op == "acceptances":
            d = b["deployment_id"]
            dep = self.deployments.get(d)
            check(dep and (caller == "ops" or caller == "team/" + dep["team_id"]), 404, "not_found")
            a = b["advisory_id"]
            check(a in self.opened[d], 409, "not_exposed")
            seq = self._begin_accept(day)
            self._invalidate_summary(day)
            self.acceptances.setdefault((d, a), []).append((seq, day, b["until"]))
            self.acceptances_by_dep.setdefault(d, {}).setdefault(a, []).append((seq, day, b["until"]))
            return 201, {"acceptance": {"deployment_id": d, "advisory_id": a, "from": day, "until": b["until"]}}

        if op == "plans":
            check(day not in self.planned, 409, "already_planned")
            self._begin_accept(day)
            self._invalidate_summary(day)
            if saved is None:
                frozen = {
                    d for d, spans in self.freezes.items()
                    if any(lo <= day <= hi for lo, hi in spans)
                }
                args = (day, b["slots"], self.deployments, self.releases,
                        self.advisories, list(self.exposures(day)),
                        set(self.yanked), frozen, version_key, self.release_reqs)
                try:
                    upgrades = (plan or reference)(*args)
                except Exception:
                    upgrades = reference(*args)
                saved = {"plan": dict(b, upgrades=upgrades)}
            self.planned.add(day)
            return 201, saved

        dep = self.deployments[ident]
        if op == "scans":
            new_raw = {}
            new_vk = {}
            norm_pkgs = []
            for p in b["packages"]:
                eco = p.get("ecosystem", "plain")
                pkg, ver = p["package"], p["version"]
                vk = version_key(eco, ver)
                check(vk in self.release_map.get((eco, pkg), {}), 409, "unknown_release")
                ep = (eco, pkg)
                new_raw[ep] = ver
                new_vk[ep] = vk
                norm_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
            norm_pkgs.sort(key=lambda x: (x["ecosystem"], x["package"]))
            via_map = compute_via(new_raw, self.release_reqs)

            was_late = day < self.day
            seq = self._begin_accept(day)
            self._invalidate_summary(day)

            entry = (day, seq, norm_pkgs, new_vk, new_raw, via_map)
            scans = self.dep_scans[ident]
            if not was_late:
                old_vk = self.inventory_vk[ident]
                self.inventory[ident] = new_raw
                self.inventory_vk[ident] = new_vk
                self.via_now[ident] = via_map
                self.dep_touched_pkgs[ident].update(new_vk)
                scans.append(entry)
                for key in old_vk.keys() | new_vk.keys():
                    if old_vk.get(key) != new_vk.get(key):
                        for a in self.by_package.get(key, ()):
                            self._forward_refresh(ident, a, day)
                dep.update(packages=norm_pkgs, last_scan_day=day)
            else:
                idx = len(scans)
                while idx > 0 and (scans[idx - 1][0], scans[idx - 1][1]) > (day, seq):
                    idx -= 1
                scans.insert(idx, entry)
                self.dep_late_scans[ident].append((seq, day))
                touched = self.dep_touched_pkgs[ident] | new_vk.keys()
                self.dep_touched_pkgs[ident] = touched
                for ep in touched:
                    for a in self.by_package.get(ep, ()):
                        ivals = _compute_intervals(scans, self.adv_hist[a], ep)
                        if ivals:
                            self.intervals[ident][a] = ivals
                            if ivals[-1][1] == _INF:
                                self.opened[ident][a] = ivals[-1][0]
                            else:
                                self.opened[ident].pop(a, None)
                        else:
                            self.intervals[ident].pop(a, None)
                            self.opened[ident].pop(a, None)
                latest = scans[-1]
                self.inventory[ident] = latest[4]
                self.inventory_vk[ident] = latest[3]
                self.via_now[ident] = latest[5]
                dep.update(packages=latest[2], last_scan_day=latest[0])
            return 200, {"deployment": dep}

        # changes
        self._begin_accept(day)
        self._invalidate_summary(day)
        dep.update({k: v for k, v in b.items() if k != "day"})
        hist = self.dep_settings_hist[ident]
        entry = (day, dep["criticality"], list(dep["windows"]))
        if hist[-1][0] == day:
            hist[-1] = entry
        else:
            hist.append(entry)
        return 200, {"deployment": dep}
