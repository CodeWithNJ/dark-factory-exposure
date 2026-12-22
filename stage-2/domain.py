import re
from functools import lru_cache

try:
    from planner import plan
except ModuleNotFoundError:
    plan = None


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


@lru_cache(32768)
def version(v):
    string(v, r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
    return tuple(map(int, v.split(".")))


def affected(advisory, v):
    return any((r["introduced"] is None or version(r["introduced"]) <= version(v))
               and (r["fixed"] is None or version(v) < version(r["fixed"]))
               for r in advisory["ranges"])


def settings(body):
    if "windows" in body:
        windows = array(body["windows"])
        for w in windows:
            number(w, 0, 6)
        check(windows and len(set(windows)) == len(windows))
    if "criticality" in body:
        number(body["criticality"], 1, 5)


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
            fields(p, "package version")
            string(p["package"], PACKAGE)
            version(p["version"])
            check(p["package"] not in names)
            names.add(p["package"])
    elif op == "plans":
        fields(b, "day slots")
        number(b["slots"], 0, 1000)
    elif op == "exploited":
        fields(b, "day")
    elif op == "releases":
        fields(b, "day package version")
        string(b["package"], PACKAGE)
        version(b["version"])
    else:
        fields(b, "day advisory_id package ranges severity likelihood")
        string(b["package"], PACKAGE)
        string(b["advisory_id"], ID)
        number(b["severity"], 0, 100)
        number(b["likelihood"], 0, 1000)
        check(1 <= len(array(b["ranges"])) <= 10)
        for r in b["ranges"]:
            fields(r, "introduced fixed")
            lo, hi = [version(r[k]) if r[k] is not None else None
                      for k in ("introduced", "fixed")]
            check(lo is None or hi is None or lo < hi)


def deadline_days(s):
    return 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180


def weight(e, deployments, advisories):
    return (deployments[e["deployment_id"]]["criticality"]
            * advisories[e["advisory_id"]]["severity"]
            * (10 if e["exploited"] else 1) * (5 if e["overdue"] else 1))


def reference(day, slots, deployments, releases, advisories, exposures):
    result, used, cache = [], set(), {}
    for e in sorted(exposures, key=lambda x: (-weight(x, deployments, advisories),
                                              x["deployment_id"], x["advisory_id"])):
        if len(result) == slots:
            break
        d, p, a = e["deployment_id"], e["package"], e["advisory_id"]
        if (d, p) in used or day % 7 not in deployments[d]["windows"]:
            continue
        key = a, e["version"]
        if key not in cache:
            cache[key] = next((v for v in releases[p] if version(v) > version(e["version"])
                               and not affected(advisories[a], v)), None)
        if cache[key]:
            result.append(dict(deployment_id=d, package=p, version=cache[key]))
            used.add((d, p))
    return result


class Fleet:
    def __init__(self, seed=None):
        self.day = 0
        self._summary = None
        self.tokens, self.deployments, self.advisories = {}, {}, {}
        self.releases, self.inventory, self.opened, self.by_package = {}, {}, {}, {}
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
        v = self.inventory[d].get(adv["package"])
        if v and affected(adv, v):
            self.opened[d].setdefault(a, day)
        else:
            self.opened[d].pop(a, None)

    def exposures(self, day, caller="ops", selected=None, after=("", "")):
        for d in sorted(self.deployments):
            dep = self.deployments[d]
            if selected is not None and selected != d:
                continue
            if caller != "ops" and caller != "team/" + dep["team_id"]:
                continue
            for a in sorted(self.opened[d]):
                if (d, a) <= after:
                    continue
                adv, start = self.advisories[a], self.opened[d][a]
                p, s = adv["package"], adv["severity"]
                due = start + deadline_days(s)
                yield dict(deployment_id=d, advisory_id=a, package=p, version=self.inventory[d][p],
                           opened_day=start, fix_by=due, exploited=adv["exploited_day"] is not None,
                           overdue=day > due)

    def summary(self):
        if self._summary is not None:
            return self._summary
        # Aggregate directly without sorting or constructing individual exposure records.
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

    def apply(self, op, ident, b, saved=None):
        day = b["day"]
        check(day >= self.day, 409, "stale_time")
        # Store serializes reads and writes. Reset and import construct a fresh Fleet.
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
            versions = self.releases.setdefault(b["package"], [])
            check(b["version"] not in versions, 409, "already_released")
            versions.append(b["version"])
            versions.sort(key=version)
            return 201, {"release": b}
        if op == "advisories":
            a, p = b["advisory_id"], b["package"]
            check(a not in self.advisories, 409, "already_exists")
            adv = dict(b, published_day=day, exploited_day=None)
            del adv["day"]
            self.advisories[a] = adv
            self.by_package.setdefault(p, []).append(a)
            for d in self.deployments:
                self.refresh(d, a, day)
            return 201, {"advisory": adv}
        if op == "exploited":
            adv = self.advisories[ident]
            check(adv["exploited_day"] is None, 409, "already_exploited")
            adv["exploited_day"] = day
            return 200, {"advisory": adv}
        if op == "plans":
            check(day not in self.planned, 409, "already_planned")
            if saved is None:
                args = day, b["slots"], self.deployments, self.releases, self.advisories, list(self.exposures(day))
                try:
                    upgrades = (plan or reference)(*args)
                except Exception:
                    upgrades = reference(*args)
                saved = {"plan": dict(b, upgrades=upgrades)}
            self.planned.add(day)
            return 201, saved
        dep = self.deployments[ident]
        if op == "scans":
            new = {p["package"]: p["version"] for p in b["packages"]}
            check(all(v in self.releases.get(p, ()) for p, v in new.items()), 409, "unknown_release")
            old, self.inventory[ident] = self.inventory[ident], new
            for p in old.keys() | new.keys():
                if old.get(p) != new.get(p):
                    for a in self.by_package.get(p, ()):
                        self.refresh(ident, a, day)
            dep.update(packages=sorted(b["packages"], key=lambda p: p["package"]), last_scan_day=day)
        else:
            dep.update({k: v for k, v in b.items() if k != "day"})
        return 200, {"deployment": dep}
