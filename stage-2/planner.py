"""Stage 2 baseline planner. Preserves Rule 3/4 with shared slots, yanks, freezes, and version keys."""
from bisect import bisect_left
from collections import defaultdict


def plan(day, slots, deployments, releases, advisories, exposures, yanked, frozen, version_key):
    if slots <= 0 or not exposures:
        return []
    groups = {}
    for e in exposures:
        d, eco, p = e["deployment_id"], e["ecosystem"], e["package"]
        if d not in frozen and day % 7 in deployments[d]["windows"]:
            groups.setdefault((d, eco, p), []).append(e)
    if not groups:
        return []

    index = {}
    for eco, p in {(eco, p) for _, eco, p in groups}:
        versions = releases.get((eco, p), ())
        keys = [version_key(eco, v) for v in versions]
        n = len(keys)
        positions = {keys[i]: i for i in range(n)}
        allowed = [(eco, p, v) not in yanked for v in versions]
        events = defaultdict(int)
        events[0] = 0
        weights, affected = {}, {}
        for aid, a in advisories.items():
            if a["ecosystem"] != eco or a["package"] != p:
                continue
            w = a["severity"] * (10 if a["exploited_day"] is not None and a["exploited_day"] <= day else 1)
            weights[aid] = w
            spans = []
            for r in a["ranges"]:
                lo = bisect_left(keys, version_key(eco, r["introduced"])) if r["introduced"] else 0
                hi = bisect_left(keys, version_key(eco, r["fixed"])) if r["fixed"] else n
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
                events[lo] += w
                events[hi] -= w
        index[(eco, p)] = (versions, positions, allowed, events, weights, affected)

    ranked = []
    cache = {}
    for (d, eco, p), rows in groups.items():
        versions, positions, allowed, events, weights, affected = index[(eco, p)]
        n = len(versions)
        if n == 0:
            continue
        cur_vk = version_key(eco, rows[0]["version"])
        current = positions.get(cur_vk)
        if current is None:
            continue
        overdue = tuple(sorted(e["advisory_id"] for e in rows if day > e["fix_by"]))
        ckey = (eco, p, current, overdue)
        if ckey not in cache:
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
            pts = sorted(delta)
            risk = active = 0
            best = None
            closing_spans = []
            m = len(pts)
            for idx_p, pt in enumerate(pts):
                risk += delta[pt]
                active += counts.get(pt, 0)
                if active < len(rows):
                    end = pts[idx_p + 1] if idx_p + 1 < m else n
                    lo_i = max(current + 1, pt)
                    hi_i = min(n, end)
                    if lo_i < hi_i:
                        gain = total - risk
                        closing_spans.append((lo_i, hi_i, gain))
                        if best is None or risk < best[0]:
                            for i in range(lo_i, hi_i):
                                if allowed[i]:
                                    best = (risk, i)
                                    break
            cache[ckey] = None if best is None else (total - best[0], best[1], closing_spans)
        res = cache[ckey]
        if res is not None:
            gain, best_i, closing_spans = res
            ranked.append((-gain * deployments[d]["criticality"], d, eco, p, best_i, closing_spans))

    ranked.sort(key=lambda x: (x[0], x[1], x[2], x[3]))
    result = []
    used_slots = 0
    shared = {}
    for _, d, eco, p, best_i, closing_spans in ranked:
        versions = index[(eco, p)][0]
        if used_slots < slots:
            v = versions[best_i]
            result.append({"deployment_id": d, "ecosystem": eco, "package": p, "version": v})
            if eco == "plain":
                used_slots += 1
            else:
                s = shared.setdefault((eco, p), set())
                if best_i not in s:
                    s.add(best_i)
                    used_slots += 1
        elif eco != "plain" and (eco, p) in shared:
            best_shared = None
            for i in shared[(eco, p)]:
                for lo_i, hi_i, gain in closing_spans:
                    if lo_i <= i < hi_i:
                        cand = (gain, -i, i)
                        if best_shared is None or cand > best_shared:
                            best_shared = cand
                        break
            if best_shared is not None:
                result.append({"deployment_id": d, "ecosystem": eco, "package": p, "version": versions[best_shared[2]]})
    return result