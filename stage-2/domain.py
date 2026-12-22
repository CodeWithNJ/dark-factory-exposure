import re
from bisect import insort
from functools import lru_cache

try:
    from planner import plan
except ModuleNotFoundError:
    plan = None

ECOSYSTEMS = ("plain", "wren", "heron", "crane")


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


def validate(op, b):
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
        fields(b, "day")
    elif op in ("releases", "yanks"):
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


def reference(day, slots, deployments, releases, advisories, exposures, yanked, frozen, ver_key=version_key):
    if slots <= 0:
        return []
    result, used_dp = [], set()
    used_slots = 0
    shared_by_pkg = {}
    cache = {}
    for e in sorted(exposures, key=lambda x: (-weight(x, deployments, advisories),
                                              x["deployment_id"], x["advisory_id"])):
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
                    (v for v in releases.get((eco, p), ())
                     if (eco, p, v) not in yanked
                     and ver_key(eco, v) > cur_vk
                     and not any(
                         (r["introduced"] is None or ver_key(eco, r["introduced"]) <= ver_key(eco, v))
                         and (r["fixed"] is None or ver_key(eco, v) < ver_key(eco, r["fixed"]))
                         for r in adv["ranges"])),
                    None,
                )
            chosen = cache[ckey]
        elif eco != "plain" and (eco, p) in shared_by_pkg:
            for v in shared_by_pkg[(eco, p)]:
                vk = ver_key(eco, v)
                if vk > cur_vk and not any(
                    (r["introduced"] is None or ver_key(eco, r["introduced"]) <= vk)
                    and (r["fixed"] is None or vk < ver_key(eco, r["fixed"]))
                    for r in adv["ranges"]
                ):
                    chosen = v
                    break
        if chosen is not None:
            result.append(dict(deployment_id=d, ecosystem=eco, package=p, version=chosen))
            used_dp.add((d, eco, p))
            if eco == "plain":
                used_slots += 1
            else:
                pkg_shared = shared_by_pkg.setdefault((eco, p), [])
                if chosen not in pkg_shared:
                    used_slots += 1
                    insort(pkg_shared, chosen, key=lambda x: ver_key(eco, x))
    return result


class Fleet:
    def __init__(self, seed=None):
        self.day = 0
        self._summary = None
        self.tokens, self.deployments, self.advisories = {}, {}, {}
        self.releases, self.release_map = {}, {}
        self.yanked, self.freezes = set(), {}
        self.inventory, self.opened, self.by_package = {}, {}, {}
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
            self.inventory[d], self.opened[d] = {}, {}

    def assign(self, caller, token):
        string(token)
        check(token not in self.history)
        self.history.add(token)
        self.tokens[token] = caller

    def refresh(self, d, a, day):
        adv = self.advisories[a]
        v = self.inventory[d].get((adv["ecosystem"], adv["package"]))
        if v and affected(adv, v):
            self.opened[d].setdefault(a, day)
        else:
            self.opened[d].pop(a, None)

    def exposures(self, day, caller="ops", selected=None, ecosystem=None, after=("", "")):
        for d in sorted(self.deployments):
            dep = self.deployments[d]
            if selected is not None and selected != d:
                continue
            if caller != "ops" and caller != "team/" + dep["team_id"]:
                continue
            for a in sorted(self.opened[d]):
                if (d, a) <= after:
                    continue
                adv = self.advisories[a]
                eco = adv["ecosystem"]
                if ecosystem is not None and eco != ecosystem:
                    continue
                start = self.opened[d][a]
                p, s = adv["package"], adv["severity"]
                due = start + deadline_days(s)
                yield dict(deployment_id=d, advisory_id=a, ecosystem=eco, package=p,
                           version=self.inventory[d][(eco, p)], opened_day=start, fix_by=due,
                           exploited=adv["exploited_day"] is not None, overdue=day > due)

    def summary(self):
        if self._summary is not None:
            return self._summary
        factors = {}
        for a, adv in self.advisories.items():
            flagged = adv["exploited_day"] is not None
            severity = adv["severity"]
            factors[a] = self.day - deadline_days(severity), flagged, severity * (10 if flagged else 1)
        total = overdue = exploited = risk = 0
        for d, opened in self.opened.items():
            total += len(opened)
            subtotal = 0
            for a, start in opened.items():
                cutoff, flagged, base = factors[a]
                late = start < cutoff
                overdue += late
                exploited += flagged
                subtotal += base * (5 if late else 1)
            risk += subtotal * self.deployments[d]["criticality"]
        self._summary = dict(day=self.day, open_exposures=total, overdue=overdue,
                             exploited_open=exploited, risk=risk)
        return self._summary

    def apply(self, op, ident, b, saved=None, caller="ops"):
        day = b["day"]
        check(day >= self.day, 409, "stale_time")
        self._summary = None
        if op == "tokens":
            target = b["role"] if "role" in b else "team/" + b["team_id"]
            old = next((k for k, v in self.tokens.items() if v == target), None)
            check(old, 404, "not_found")
            check(b["token"] not in self.history, 409, "token_taken")
            self.assign(target, b["token"])
            del self.tokens[old]
            return 200, {"token": {k: v for k, v in b.items() if k != "token"}}
        if op == "releases":
            eco = b.get("ecosystem", "plain")
            pkg = b["package"]
            ver = b["version"]
            vk = version_key(eco, ver)
            rmap = self.release_map.setdefault((eco, pkg), {})
            check(vk not in rmap, 409, "already_released")
            rmap[vk] = ver
            versions = self.releases.setdefault((eco, pkg), [])
            insort(versions, ver, key=lambda x: version_key(eco, x))
            return 201, {"release": {"ecosystem": eco, "package": pkg, "version": ver, "day": day}}
        if op == "yanks":
            eco = b.get("ecosystem", "plain")
            pkg = b["package"]
            vk = version_key(eco, b["version"])
            rmap = self.release_map.get((eco, pkg), {})
            check(vk in rmap, 409, "unknown_release")
            released_ver = rmap[vk]
            ykey = (eco, pkg, released_ver)
            check(ykey not in self.yanked, 409, "already_yanked")
            self.yanked.add(ykey)
            return 200, {"yank": {"ecosystem": eco, "package": pkg, "version": released_ver, "day": day}}
        if op == "advisories":
            a, eco, p = b["advisory_id"], b.get("ecosystem", "plain"), b["package"]
            check(a not in self.advisories, 409, "already_exists")
            adv = {
                "advisory_id": a,
                "ecosystem": eco,
                "package": p,
                "ranges": b["ranges"],
                "severity": b["severity"],
                "likelihood": b["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            self.advisories[a] = adv
            self.by_package.setdefault((eco, p), []).append(a)
            for d in self.deployments:
                self.refresh(d, a, day)
            return 201, {"advisory": adv}
        if op == "exploited":
            adv = self.advisories[ident]
            check(adv["exploited_day"] is None, 409, "already_exploited")
            adv["exploited_day"] = day
            return 200, {"advisory": adv}
        if op == "freezes":
            d = b["deployment_id"]
            dep = self.deployments.get(d)
            check(dep and (caller == "ops" or caller == "team/" + dep["team_id"]), 404, "not_found")
            self.freezes.setdefault(d, []).append((b["from"], b["until"]))
            return 201, {"freeze": {"deployment_id": d, "from": b["from"], "until": b["until"], "day": day}}
        if op == "plans":
            check(day not in self.planned, 409, "already_planned")
            if saved is None:
                frozen = {
                    d for d, spans in self.freezes.items()
                    if any(lo <= day <= hi for lo, hi in spans)
                }
                args = (day, b["slots"], self.deployments, self.releases,
                        self.advisories, list(self.exposures(day)),
                        set(self.yanked), frozen, version_key)
                try:
                    upgrades = (plan or reference)(*args)
                except Exception:
                    upgrades = reference(*args)
                saved = {"plan": dict(b, upgrades=upgrades)}
            self.planned.add(day)
            return 201, saved
        dep = self.deployments[ident]
        if op == "scans":
            new = {}
            norm_pkgs = []
            for p in b["packages"]:
                eco = p.get("ecosystem", "plain")
                pkg, ver = p["package"], p["version"]
                vk = version_key(eco, ver)
                check(vk in self.release_map.get((eco, pkg), {}), 409, "unknown_release")
                new[(eco, pkg)] = ver
                norm_pkgs.append({"ecosystem": eco, "package": pkg, "version": ver})
            old, self.inventory[ident] = self.inventory[ident], new
            for key in old.keys() | new.keys():
                if old.get(key) != new.get(key):
                    for a in self.by_package.get(key, ()):
                        self.refresh(ident, a, day)
            norm_pkgs.sort(key=lambda x: (x["ecosystem"], x["package"]))
            dep.update(packages=norm_pkgs, last_scan_day=day)
        else:
            dep.update({k: v for k, v in b.items() if k != "day"})
        return 200, {"deployment": dep}