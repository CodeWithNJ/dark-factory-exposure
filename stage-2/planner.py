"""Stage 1 planner. All indices and scores are local to a single snapshot."""
from bisect import bisect_left
from collections import defaultdict


def _version(value):
    return tuple(map(int, value.split(".")))


def plan(day, slots, deployments, releases, advisories, exposures):
    if not slots:
        return []
    groups = {}
    for e in exposures:
        d, p = e["deployment_id"], e["package"]
        if day % 7 in deployments[d]["windows"]:
            groups.setdefault((d, p), []).append(e)

    # Compress releases into intervals with identical advisory membership.
    index = {}
    for p in {p for _, p in groups}:
        versions = releases[p]
        keys = list(map(_version, versions))
        n = len(keys)
        events = defaultdict(int)
        events[0] = 0
        weights, affected = {}, {}
        for aid, a in advisories.items():
            if a["package"] != p:
                continue
            weight = a["severity"] * (10 if a["exploited_day"] is not None
                                      and a["exploited_day"] <= day else 1)
            weights[aid] = weight
            spans = []
            for r in a["ranges"]:
                lo = bisect_left(keys, _version(r["introduced"])) if r["introduced"] else 0
                hi = bisect_left(keys, _version(r["fixed"])) if r["fixed"] else n
                if lo < hi:
                    spans.append((lo, hi))
            merged = []
            for lo, hi in sorted(spans):
                if merged and lo <= merged[-1][1]:
                    merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
                else:
                    merged.append((lo, hi))
            affected[aid] = merged
            for lo, hi in merged:
                events[lo] += weight
                events[hi] -= weight
        index[p] = (dict(zip(versions, range(n))), events, weights, affected)

    ranked = []
    cache = {}
    for (d, p), rows in groups.items():
        positions, events, weights, affected = index[p]
        current = positions[rows[0]["version"]]
        overdue = tuple(sorted(e["advisory_id"] for e in rows if day > e["fix_by"]))
        key = (p, current, overdue)
        if key not in cache:
            # The first end of a currently active range is the first valid
            # repair. Later candidates must also close at least one exposure.
            delta = events.copy()
            counts = defaultdict(int)
            total = 0
            late = set(overdue)
            for e in rows:
                aid = e["advisory_id"]
                extra = 4 * weights[aid] if aid in late else 0
                total += weights[aid] + extra
                for lo, hi in affected[aid]:
                    counts[lo] += 1
                    counts[hi] -= 1
                    delta[lo] += extra
                    delta[hi] -= extra
            risk = active = 0
            best = None
            for i in sorted(delta):
                risk += delta[i]
                active += counts.get(i, 0)
                if current < i < len(positions) and active < len(rows):
                    if best is None or risk < best[0]:
                        best = (risk, i)
            cache[key] = None if best is None else (total - best[0], best[1])
        result = cache[key]
        if result is not None:
            gain, i = result
            ranked.append((-gain * deployments[d]["criticality"], d, p, releases[p][i]))
    return [dict(deployment_id=d, package=p, version=v)
            for _, d, p, v in sorted(ranked)[:slots]]
