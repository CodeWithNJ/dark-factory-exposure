"""Independent Stage 2 simulator, rule validator, and reference policy."""
from bisect import insort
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


def in_ranges(eco, vk, ranges, ver_key=version_key):
    for r in ranges:
        lo_ok = r["introduced"] is None or ver_key(eco, r["introduced"]) <= vk
        hi_ok = r["fixed"] is None or vk < ver_key(eco, r["fixed"])
        if lo_ok and hi_ok:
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


def validate_plan_rules(day, slots, deployments, releases, advisories, exposures,
                        yanked, frozen, upgrades, ver_key=version_key):
    assert isinstance(upgrades, list), "upgrades must be a list"
    inv = {}
    for d, dep in deployments.items():
        inv[d] = {(p["ecosystem"], p["package"]): p["version"] for p in dep["packages"]}

    rel_exact = {}
    for key, vers in releases.items():
        rel_exact[key] = set(vers)

    used_dp = set()
    used_slots = 0
    shared_slots = set()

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
        if eco == "plain":
            used_slots += 1
        else:
            skey = (eco, pkg, vk)
            if skey not in shared_slots:
                shared_slots.add(skey)
                used_slots += 1

    assert used_slots <= slots, f"used {used_slots} slots > {slots}"

    if used_slots < slots:
        # Rule 4: no further upgrade allowed by Rule 3 can close an open exposure
        exp_by_dp = {}
        for e in exposures:
            exp_by_dp.setdefault((e["deployment_id"], e["ecosystem"], e["package"]), []).append(e)
        for (d, eco, pkg), rows in exp_by_dp.items():
            if (d, eco, pkg) in used_dp:
                continue
            if d in frozen or day % 7 not in deployments[d]["windows"]:
                continue
            cur_vk = ver_key(eco, rows[0]["version"])
            for v in releases.get((eco, pkg), ()):
                if (eco, pkg, v) in yanked:
                    continue
                vk = ver_key(eco, v)
                if vk <= cur_vk:
                    continue
                for e in rows:
                    if not in_ranges(eco, vk, advisories[e["advisory_id"]]["ranges"], ver_key):
                        raise AssertionError(
                            f"Rule 4 violated: used {used_slots}/{slots} slots, "
                            f"but {(d, eco, pkg)} -> {v} closes {e['advisory_id']}"
                        )


def reference_plan(day, slots, deployments, releases, advisories, exposures,
                   yanked, frozen, ver_key=version_key):
    if slots <= 0:
        return []
    result = []
    used_dp = set()
    used_slots = 0
    shared_by_pkg = {}
    cache = {}
    ranked = sorted(
        exposures,
        key=lambda x: (-exposure_weight(x, deployments, advisories),
                       x["deployment_id"], x["advisory_id"]),
    )
    for e in ranked:
        d, eco, p, a = e["deployment_id"], e["ecosystem"], e["package"], e["advisory_id"]
        if d in frozen or day % 7 not in deployments[d]["windows"]:
            continue
        if (d, eco, p) in used_dp:
            continue
        cur_vk = ver_key(eco, e["version"])
        adv = advisories[a]
        chosen = None
        if used_slots < slots:
            ckey = (a, cur_vk)
            if ckey not in cache:
                cache[ckey] = next(
                    (
                        v for v in releases.get((eco, p), ())
                        if (eco, p, v) not in yanked
                        and ver_key(eco, v) > cur_vk
                        and not in_ranges(eco, ver_key(eco, v), adv["ranges"], ver_key)
                    ),
                    None,
                )
            chosen = cache[ckey]
        elif eco != "plain" and (eco, p) in shared_by_pkg:
            for v in shared_by_pkg[(eco, p)]:
                vk = ver_key(eco, v)
                if vk > cur_vk and not in_ranges(eco, vk, adv["ranges"], ver_key):
                    chosen = v
                    break
        if chosen is not None:
            result.append({"deployment_id": d, "ecosystem": eco, "package": p, "version": chosen})
            used_dp.add((d, eco, p))
            if eco == "plain":
                used_slots += 1
            else:
                pkg_shared = shared_by_pkg.setdefault((eco, p), [])
                if chosen not in pkg_shared:
                    used_slots += 1
                    insort(pkg_shared, chosen, key=lambda x: ver_key(eco, x))
    return result


class SimFleet:
    def __init__(self, deployments):
        self.deployments = {}
        self.inventory = {}
        self.opened = {}
        self.releases = {}
        self.release_map = {}
        self.advisories = {}
        self.by_package = {}
        self.yanked = set()
        self.freezes = {}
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

    def add_release(self, eco, pkg, ver):
        vk = version_key(eco, ver)
        rmap = self.release_map.setdefault((eco, pkg), {})
        if vk not in rmap:
            rmap[vk] = ver
            insort(self.releases.setdefault((eco, pkg), []), ver, key=lambda x: version_key(eco, x))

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

    def _refresh(self, d, a, day):
        adv = self.advisories[a]
        v = self.inventory[d].get((adv["ecosystem"], adv["package"]))
        if v and in_ranges(adv["ecosystem"], version_key(adv["ecosystem"], v), adv["ranges"]):
            self.opened[d].setdefault(a, day)
        else:
            self.opened[d].pop(a, None)

    def exposures(self, day):
        rows = []
        for d in sorted(self.deployments):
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
        for eco, pkg, ver in ev.get("releases", ()):
            fleet.add_release(eco, pkg, ver)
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
                fleet.advisories, exps, set(fleet.yanked), frozen, version_key
            )
            dt_ms = (time.perf_counter() - t0) * 1000.0
            times_ms.append(dt_ms)
            if dt_ms > max_ms:
                max_ms = dt_ms
            if check_rules:
                validate_plan_rules(
                    day, slots, fleet.deployments, fleet.releases,
                    fleet.advisories, exps, fleet.yanked, frozen, upgrades, version_key
                )
            # Apply upgrades as team deploys + scanner reports on plan day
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
