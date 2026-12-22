"""Stage 2 shared-slot patch planner with window-gap, deadline-cliff, and submodular slot selection."""
from bisect import bisect_left
from collections import defaultdict
import heapq


def plan(day, slots, deployments, releases, advisories, exposures, yanked, frozen, version_key):
    if slots <= 0 or not exposures:
        return []

    # Step 1: Identify eligible deployments on `day`, compute window gap, group exposures by (d, eco, p).
    dep_gap = {}
    groups = defaultdict(list)
    mod7 = day % 7
    for e in exposures:
        d = e["deployment_id"]
        gap = dep_gap.get(d)
        if gap is None:
            if d in frozen:
                dep_gap[d] = 0
                continue
            wins = deployments[d]["windows"]
            if mod7 not in wins:
                dep_gap[d] = 0
                continue
            gap = min(((w - mod7) % 7) or 7 for w in wins)
            dep_gap[d] = gap
        elif gap == 0:
            continue
        groups[(d, e["ecosystem"], e["package"])].append(e)

    if not groups:
        return []

    # Step 2: Index each active package (eco, p) using advisory-interval compression.
    pkg_groups = defaultdict(list)
    for (d, eco, p), rows in groups.items():
        pkg_groups[(eco, p)].append((d, rows))

    plain_candidates = []
    shared_slots = {}
    sg_deps = []
    sg_best_fallback = []
    plain_fallback = []

    LOOKAHEAD_EXTRA = 3
    LIKELIHOOD_ALPHA = 0.15

    for (eco, p), d_rows_list in pkg_groups.items():
        versions = releases.get((eco, p), ())
        n = len(versions)
        if n == 0:
            continue
        keys = [version_key(eco, v) for v in versions]
        pos_map = {keys[i]: i for i in range(n)}
        allowed = [(eco, p, v) not in yanked for v in versions]
        if not any(allowed):
            continue

        events = defaultdict(float)
        events[0] = 0.0
        affected = {}
        adv_weight = {}
        for aid, a in advisories.items():
            if a["ecosystem"] != eco or a["package"] != p:
                continue
            is_exp = a["exploited_day"] is not None and a["exploited_day"] <= day
            base_w = float(a["severity"]) * (
                10.0 if is_exp else (1.0 + LIKELIHOOD_ALPHA * a.get("likelihood", 0) / 1000.0)
            )
            adv_weight[aid] = base_w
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
                events[lo] += base_w
                events[hi] -= base_w

        pts = sorted(events)
        m = len(pts)
        seg_first_allowed = []
        seg_base_risk = []
        running_risk = 0.0
        for idx_p, pt in enumerate(pts):
            running_risk += events[pt]
            end = pts[idx_p + 1] if idx_p + 1 < m else n
            if pt >= n:
                continue
            first_ok = None
            for i in range(pt, min(end, n)):
                if allowed[i]:
                    first_ok = i
                    break
            if first_ok is not None:
                seg_first_allowed.append((pt, min(end, n), first_ok))
                seg_base_risk.append(running_risk)

        if not seg_first_allowed:
            continue

        eval_cache = {}

        def eval_signature(cur_idx, horizon, rows):
            sig_items = []
            for e in rows:
                od_h = max(0, min(horizon, day + horizon - 1 - e["fix_by"]))
                sig_items.append((e["advisory_id"], od_h))
            sig_items.sort()
            ckey = (cur_idx, horizon, tuple(sig_items))
            cached = eval_cache.get(ckey)
            if cached is not None:
                return cached

            extra_delta = defaultdict(float)
            count_delta = defaultdict(int)
            stay_loss = 0.0
            num_open = len(rows)
            for e in rows:
                aid = e["advisory_id"]
                bw = adv_weight[aid]
                od_h = max(0, min(horizon, day + horizon - 1 - e["fix_by"]))
                stay_loss += bw * (horizon + 4.0 * od_h)
                for lo, hi in affected[aid]:
                    count_delta[lo] += 1
                    count_delta[hi] -= 1
                    extra_delta[lo] += 4.0 * bw * od_h
                    extra_delta[hi] -= 4.0 * bw * od_h

            extra_risk = 0.0
            active_open = 0
            seg_ptr = 0
            n_seg = len(seg_first_allowed)
            closing_options = []
            for pt in pts:
                extra_risk += extra_delta.get(pt, 0.0)
                active_open += count_delta.get(pt, 0)
                while seg_ptr < n_seg and seg_first_allowed[seg_ptr][0] < pt:
                    seg_ptr += 1
                if seg_ptr < n_seg and seg_first_allowed[seg_ptr][0] == pt:
                    _, _, first_ok = seg_first_allowed[seg_ptr]
                    if first_ok > cur_idx and active_open < num_open:
                        post_loss = horizon * seg_base_risk[seg_ptr] + extra_risk
                        closing_options.append((first_ok, stay_loss - post_loss))

            eval_cache[ckey] = closing_options
            return closing_options

        if eco == "plain":
            for d, rows in d_rows_list:
                cur_vk = version_key(eco, rows[0]["version"])
                cur_idx = pos_map.get(cur_vk)
                if cur_idx is None:
                    continue
                horizon = dep_gap[d] + LOOKAHEAD_EXTRA
                opts = eval_signature(cur_idx, horizon, rows)
                if not opts:
                    continue
                best_i, best_g = max(opts, key=lambda x: (x[1], -x[0]))
                total_g = best_g * deployments[d]["criticality"]
                if total_g > 0.0:
                    plain_candidates.append((-total_g, d, p, versions[best_i]))
                else:
                    plain_fallback.append((-total_g, d, p, versions[best_i]))
        else:
            super_map = defaultdict(list)
            for d, rows in d_rows_list:
                cur_vk = version_key(eco, rows[0]["version"])
                cur_idx = pos_map.get(cur_vk)
                if cur_idx is None:
                    continue
                horizon = dep_gap[d] + LOOKAHEAD_EXTRA
                sig = tuple(sorted(
                    (e["advisory_id"], max(0, min(horizon, day + horizon - 1 - e["fix_by"])))
                    for e in rows
                ))
                super_map[(cur_idx, horizon, sig)].append((d, rows))

            for (cur_idx, horizon, sig), member_list in super_map.items():
                opts = eval_signature(cur_idx, horizon, member_list[0][1])
                if not opts:
                    continue
                total_crit = sum(deployments[d]["criticality"] for d, _ in member_list)
                sg_id = len(sg_deps)
                sg_deps.append([d for d, _ in member_list])
                best_opt = max(opts, key=lambda x: (x[1], -x[0]))
                sg_best_fallback.append((best_opt[1] * total_crit, versions[best_opt[0]], eco, p))
                for first_ok, g_per_crit in opts:
                    if g_per_crit > 0.0:
                        ver = versions[first_ok]
                        shared_slots.setdefault((eco, p, ver), []).append((sg_id, g_per_crit * total_crit))

    # Step 3: Lazy greedy submodular selection over positive-gain plain + shared slots.
    heap = []
    for score_neg, d, p, ver in plain_candidates:
        heap.append((score_neg, (0, d, "plain", p, ver), 0, (d, p, ver)))
    for (eco, p, ver), pairs in shared_slots.items():
        tot = sum(g for _, g in pairs)
        if tot > 0.0:
            heap.append((-tot, (1, eco, p, version_key(eco, ver), ver), 1, (eco, p, ver)))
    heapq.heapify(heap)

    used_slots = 0
    sg_cur_gain = [0.0] * len(sg_deps)
    sg_chosen = {}
    plain_chosen = {}

    while heap and used_slots < slots:
        neg_est, tie, kind, payload = heapq.heappop(heap)
        if kind == 0:
            d, p, ver = payload
            plain_chosen[(d, p)] = ver
            used_slots += 1
        else:
            eco, p, ver = payload
            pairs = shared_slots[(eco, p, ver)]
            actual = 0.0
            for sg_id, g in pairs:
                diff = g - sg_cur_gain[sg_id]
                if diff > 0.0:
                    actual += diff
            if actual <= 0.0:
                continue
            if heap and actual + 1e-9 < -heap[0][0]:
                heapq.heappush(heap, (-actual, tie, kind, payload))
                continue
            used_slots += 1
            for sg_id, g in pairs:
                if g > sg_cur_gain[sg_id]:
                    sg_cur_gain[sg_id] = g
                    sg_chosen[sg_id] = (eco, p, ver)

    # Step 4: Rule 4 completion if used_slots < slots (0-gain / negative-gain closing upgrades).
    if used_slots < slots:
        rem = []
        for neg_g, d, p, ver in plain_fallback:
            if (d, p) not in plain_chosen:
                rem.append((neg_g, 0, d, "plain", p, ver))
        for sg_id, (g, ver, eco, p) in enumerate(sg_best_fallback):
            if sg_id not in sg_chosen:
                rem.append((-g, 1, sg_id, eco, p, ver))
        rem.sort(key=lambda x: (x[0], x[1], str(x[2]), x[3], x[4]))
        used_shared_keys = {(eco, p, ver) for (eco, p, ver) in sg_chosen.values()}
        for _, kind, ident, eco, p, ver in rem:
            if kind == 0:
                if used_slots >= slots:
                    continue
                plain_chosen[(ident, p)] = ver
                used_slots += 1
            else:
                if ident in sg_chosen:
                    continue
                skey = (eco, p, ver)
                if skey in used_shared_keys:
                    sg_chosen[ident] = skey
                elif used_slots < slots:
                    sg_chosen[ident] = skey
                    used_shared_keys.add(skey)
                    used_slots += 1

    # Step 5: Materialize sorted upgrade list.
    result = []
    for (d, p), ver in plain_chosen.items():
        result.append({"deployment_id": d, "ecosystem": "plain", "package": p, "version": ver})
    for sg_id, (eco, p, ver) in sg_chosen.items():
        for d in sg_deps[sg_id]:
            result.append({"deployment_id": d, "ecosystem": eco, "package": p, "version": ver})
    result.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return result
