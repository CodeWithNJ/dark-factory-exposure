"""Stage 3 dependency-aware shared-slot patch planner."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import heapq
import time


def _in_range_vk(vk, lo, hi):
    if lo is not None and vk < lo:
        return False
    if hi is not None and not (vk < hi):
        return False
    return True


def plan(day, slots, deployments, releases, advisories, exposures, yanked, frozen, version_key, release_reqs=None):
    if slots <= 0 or not exposures:
        return []

    LOOKAHEAD_EXTRA = 4
    LIKELIHOOD_ALPHA = 0.0

    # Step 1: Eligible deployments, window gap, and fast single-pass exposure grouping.
    dep_gap = {}
    exp_by_dep = {}  # d -> {eco: {pkg: [e, ...]}}
    mod7 = day % 7

    last_d = None
    last_gap = 0
    last_dep_ecos = None
    last_eco = None
    last_pkg_map = None
    last_p = None
    last_p_list = None

    for e in exposures:
        d = e["deployment_id"]
        if d != last_d:
            last_d = d
            last_gap = dep_gap.get(d)
            if last_gap is None:
                if d in frozen:
                    last_gap = dep_gap[d] = 0
                else:
                    wins = deployments[d]["windows"]
                    if mod7 not in wins:
                        last_gap = dep_gap[d] = 0
                    else:
                        last_gap = dep_gap[d] = min(((w - mod7) % 7) or 7 for w in wins)
            if last_gap:
                last_dep_ecos = exp_by_dep.get(d)
                if last_dep_ecos is None:
                    last_dep_ecos = {}
                    exp_by_dep[d] = last_dep_ecos
            else:
                last_dep_ecos = None
            last_eco = None
            last_p = None
        if not last_gap:
            continue

        eco = e["ecosystem"]
        if eco != last_eco:
            last_eco = eco
            last_pkg_map = last_dep_ecos.get(eco)
            if last_pkg_map is None:
                last_pkg_map = {}
                last_dep_ecos[eco] = last_pkg_map
            last_p = None

        pkg = e["package"]
        if pkg != last_p:
            last_p = pkg
            last_p_list = last_pkg_map.get(pkg)
            if last_p_list is None:
                last_p_list = []
                last_pkg_map[pkg] = last_p_list
        last_p_list.append(e)

    if not exp_by_dep:
        return []

    # Step 2: Pre-parse release_reqs & global requirement endpoints once per call.
    parsed_reqs = {}
    eco_has_reqs = set()
    global_endpoints = defaultdict(set)
    if release_reqs:
        vk_cache = {}
        for (eco, pkg, k), reqs in release_reqs.items():
            if not reqs:
                continue
            if isinstance(k, str):
                ck = (eco, k)
                vk = vk_cache.get(ck)
                if vk is None:
                    vk = version_key(eco, k)
                    vk_cache[ck] = vk
            else:
                vk = k
            lst = []
            for req in reqs:
                rp = req["package"]
                rng = req["range"]
                intro = rng["introduced"]
                fixed = rng["fixed"]
                if intro is None:
                    lo = None
                else:
                    ck = (eco, intro)
                    lo = vk_cache.get(ck)
                    if lo is None:
                        lo = version_key(eco, intro)
                        vk_cache[ck] = lo
                    global_endpoints[(eco, rp)].add(lo)
                if fixed is None:
                    hi = None
                else:
                    ck = (eco, fixed)
                    hi = vk_cache.get(ck)
                    if hi is None:
                        hi = version_key(eco, fixed)
                        vk_cache[ck] = hi
                    global_endpoints[(eco, rp)].add(hi)
                lst.append((rp, lo, hi))
            parsed_reqs[(eco, pkg, vk)] = tuple(lst)
            eco_has_reqs.add(eco)

    ep_sorted_global = {k: sorted(v) for k, v in global_endpoints.items()}

    # Index advisories per (eco, pkg)
    advs_by_pkg = defaultdict(list)
    for aid, a in advisories.items():
        advs_by_pkg[(a["ecosystem"], a["package"])].append((aid, a))

    pkg_data_cache = {}

    def get_pkg_data(eco, p):
        ep = (eco, p)
        cached = pkg_data_cache.get(ep)
        if cached is not None or ep in pkg_data_cache:
            return cached

        raw_vers = releases.get(ep, ())
        n = len(raw_vers)
        if n == 0:
            pkg_data_cache[ep] = None
            return None

        pairs = [(version_key(eco, v), v) for v in raw_vers]
        is_sorted = True
        for i in range(n - 1):
            if pairs[i][0] > pairs[i + 1][0]:
                is_sorted = False
                break
        if not is_sorted:
            pairs.sort(key=lambda x: x[0])

        keys = [vk for vk, _ in pairs]
        versions = [v for _, v in pairs]
        allowed = [(eco, p, v) not in yanked for v in versions]
        pos_map = {}
        for i, vk in enumerate(keys):
            if vk not in pos_map:
                pos_map[vk] = i

        events = defaultdict(float)
        events[0] = 0.0
        affected = {}
        adv_weight = {}

        for aid, a in advs_by_pkg.get(ep, ()):
            is_exp = a["exploited_day"] is not None and a["exploited_day"] <= day
            sev = a["severity"]
            if is_exp:
                base_w = float(sev) * 10.0
            elif LIKELIHOOD_ALPHA == 0.0:
                base_w = float(sev)
            else:
                base_w = float(sev) * (1.0 + LIKELIHOOD_ALPHA * a.get("likelihood", 0) / 1000.0)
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
        seg_ranges = []
        seg_base_risk = []
        seg_first_allowed = []
        running_risk = 0.0
        idx_to_seg = [0] * n
        for idx_p, pt in enumerate(pts):
            running_risk += events[pt]
            end = min(pts[idx_p + 1] if idx_p + 1 < m else n, n)
            if pt >= n:
                continue
            first_ok = None
            seg_idx = len(seg_ranges)
            for i in range(pt, end):
                idx_to_seg[i] = seg_idx
                if first_ok is None and allowed[i]:
                    first_ok = i
            seg_ranges.append((pt, end))
            seg_base_risk.append(running_risk)
            seg_first_allowed.append(first_ok)

        res = {
            "n": n,
            "keys": keys,
            "versions": versions,
            "allowed": allowed,
            "pos_map": pos_map,
            "pts": pts,
            "affected": affected,
            "adv_weight": adv_weight,
            "seg_ranges": seg_ranges,
            "seg_base_risk": seg_base_risk,
            "seg_first_allowed": seg_first_allowed,
            "idx_to_seg": idx_to_seg,
            "eval_cache": {},
        }
        pkg_data_cache[ep] = res
        return res

    def make_pkg_sig(rows, horizon, end1):
        """Build canonical sorted tuple of (aid, od_h) quickly (zero sort when already ascending)."""
        sig_list = []
        prev_aid = ""
        is_sorted = True
        for e in rows:
            aid = e["advisory_id"]
            if aid < prev_aid:
                is_sorted = False
            prev_aid = aid
            diff = end1 - e["fix_by"]
            od_h = 0 if diff <= 0 else (horizon if diff >= horizon else diff)
            sig_list.append((aid, od_h))
        if not is_sorted:
            sig_list.sort()
        return tuple(sig_list)

    def eval_pkg_signature(pdata, cur_idx, horizon, rows, sig_tuple=None):
        if not rows:
            return 0.0, None, ()
        if sig_tuple is None:
            sig_tuple = make_pkg_sig(rows, horizon, day + horizon - 1)
        ckey = (cur_idx, horizon, sig_tuple)
        cached = pdata["eval_cache"].get(ckey)
        if cached is not None:
            return cached

        pts = pdata["pts"]
        adv_weight = pdata["adv_weight"]
        affected = pdata["affected"]
        seg_ranges = pdata["seg_ranges"]
        seg_base_risk = pdata["seg_base_risk"]
        seg_first_allowed = pdata["seg_first_allowed"]

        extra_delta = defaultdict(float)
        count_delta = defaultdict(int)
        stay_loss = 0.0
        num_open = len(sig_tuple)

        for aid, od_h in sig_tuple:
            bw = adv_weight.get(aid)
            if bw is None:
                continue
            stay_loss += bw * (horizon + 4.0 * od_h)
            if od_h:
                w4 = 4.0 * bw * od_h
                for lo, hi in affected[aid]:
                    count_delta[lo] += 1
                    count_delta[hi] -= 1
                    extra_delta[lo] += w4
                    extra_delta[hi] -= w4
            else:
                for lo, hi in affected[aid]:
                    count_delta[lo] += 1
                    count_delta[hi] -= 1

        extra_risk = 0.0
        active_open = 0
        seg_ptr = 0
        n_seg = len(seg_ranges)
        seg_post_loss = [0.0] * n_seg
        closing_options = []

        for pt in pts:
            extra_risk += extra_delta.get(pt, 0.0)
            active_open += count_delta.get(pt, 0)
            while seg_ptr < n_seg and seg_ranges[seg_ptr][0] < pt:
                seg_ptr += 1
            if seg_ptr < n_seg and seg_ranges[seg_ptr][0] == pt:
                post_loss = horizon * seg_base_risk[seg_ptr] + extra_risk
                seg_post_loss[seg_ptr] = post_loss
                first_ok = seg_first_allowed[seg_ptr]
                if first_ok is not None and first_ok > cur_idx and active_open < num_open:
                    closing_options.append((first_ok, stay_loss - post_loss))

        res = (stay_loss, seg_post_loss, closing_options)
        pdata["eval_cache"][ckey] = res
        return res

    def idx_gain(pdata, eval_res, horizon, target_idx):
        stay_loss, seg_post_loss, _ = eval_res
        seg_id = pdata["idx_to_seg"][target_idx]
        if seg_post_loss is None:
            return -horizon * pdata["seg_base_risk"][seg_id]
        return stay_loss - seg_post_loss[seg_id]

    # Step 3: Build eco-super-groups & candidate bundles.
    dep_eco_inv = {}  # (d, eco) -> {pkg: vk}
    plain_moves = []
    dep_groups = []
    shared_effects = defaultdict(list)
    bundle_versions_map = {}

    sg_buckets_noreq = defaultdict(list)
    sg_buckets_req = defaultdict(list)

    for d, eco_map in exp_by_dep.items():
        horizon = dep_gap[d] + LOOKAHEAD_EXTRA
        end1 = day + horizon - 1
        has_any_req_eco = any(eco in eco_has_reqs for eco in eco_map)
        inv_by_eco = None
        if has_any_req_eco:
            inv_by_eco = {}
            for item in deployments[d]["packages"]:
                eco_i = item["ecosystem"]
                if eco_i in eco_map and eco_i in eco_has_reqs:
                    inv_by_eco.setdefault(eco_i, {})[item["package"]] = version_key(eco_i, item["version"])

        for eco, pkg_rows in eco_map.items():
            if eco not in eco_has_reqs:
                # Only need versions for exposed packages on this (d, eco)
                for p, rows in pkg_rows.items():
                    pdata = get_pkg_data(eco, p)
                    if pdata is None:
                        continue
                    cur_vk = version_key(eco, rows[0]["version"])
                    cur_idx = pdata["pos_map"].get(cur_vk)
                    if cur_idx is None:
                        continue
                    sig_tuple = make_pkg_sig(rows, horizon, end1)
                    if eco == "plain":
                        eval_res = eval_pkg_signature(pdata, cur_idx, horizon, rows, sig_tuple)
                        closing_opts = eval_res[2]
                        if not closing_opts:
                            continue
                        best_i, best_g = max(closing_opts, key=lambda x: (x[1], -x[0]))
                        ver = pdata["versions"][best_i]
                        vk = pdata["keys"][best_i]
                        dg_id = len(dep_groups)
                        dep_groups.append({
                            "eco": "plain", "deps": [d], "inv_vk": {p: cur_vk},
                            "total_crit": float(deployments[d]["criticality"]),
                            "horizon": horizon,
                        })
                        plain_moves.append((best_g * deployments[d]["criticality"], dg_id, ((p, vk, ver),), True))
                    else:
                        sg_buckets_noreq[(eco, p, cur_vk, horizon, sig_tuple)].append((d, rows, pdata, cur_idx))
            else:
                inv_vk = inv_by_eco.get(eco, {})
                dep_eco_inv[(d, eco)] = inv_vk
                inv_sig = tuple(sorted(inv_vk.items()))
                pkg_sigs = {}
                exp_sig_items = []
                for p in sorted(pkg_rows):
                    rows = pkg_rows[p]
                    st = make_pkg_sig(rows, horizon, end1)
                    pkg_sigs[p] = st
                    exp_sig_items.append((p, st))
                sg_buckets_req[(eco, inv_sig, horizon, tuple(exp_sig_items))].append((d, pkg_rows, pkg_sigs, inv_vk))

    # Process non-req non-plain super-groups
    for (eco, p, cur_vk, horizon, sig_tuple), members in sg_buckets_noreq.items():
        _, rows0, pdata, cur_idx = members[0]
        eval_res = eval_pkg_signature(pdata, cur_idx, horizon, rows0, sig_tuple)
        closing_opts = eval_res[2]
        if not closing_opts:
            continue
        deps_list = [m[0] for m in members]
        tot_crit = float(sum(deployments[d]["criticality"] for d in deps_list))
        dg_id = len(dep_groups)
        dep_groups.append({
            "eco": eco, "deps": deps_list, "inv_vk": {p: cur_vk},
            "total_crit": tot_crit, "horizon": horizon,
        })
        vers = pdata["versions"]
        keys = pdata["keys"]
        for first_ok, g_per_crit in closing_opts:
            ver = vers[first_ok]
            vk = keys[first_ok]
            b_sig = ((p, vk),)
            bundle_versions_map[(eco, b_sig)] = ((p, vk, ver),)
            shared_effects[(eco, b_sig)].append((dg_id, g_per_crit * tot_crit, True))

    # Fast cache for static current-inventory reverse requirements by (eco, inv_sig)
    inv_graph_cache = {}

    def get_inv_graph(eco, inv_sig, inv_vk):
        gk = (eco, inv_sig)
        res = inv_graph_cache.get(gk)
        if res is not None:
            return res
        all_pkgs = set(inv_vk)
        cur_rev = defaultdict(dict)
        for r, r_vk in inv_vk.items():
            for q, lo, hi in parsed_reqs.get((eco, r, r_vk), ()):
                if q in all_pkgs:
                    cur_rev[q][r] = (lo, hi)
        res = (all_pkgs, cur_rev)
        inv_graph_cache[gk] = res
        return res

    def solve_bundles_for_dg(eco, inv_sig, inv_vk, pkg_evals, horizon):
        all_pkgs, cur_rev = get_inv_graph(eco, inv_sig, inv_vk)
        cand_cache = {}

        def get_pkg_cands(pkg, only_closing=False):
            ck = (pkg, only_closing)
            res = cand_cache.get(ck)
            if res is not None:
                return res
            pdata = get_pkg_data(eco, pkg)
            if pdata is None:
                cand_cache[ck] = ()
                return ()
            c_vk = inv_vk.get(pkg)
            if c_vk is None:
                cand_cache[ck] = ()
                return ()
            eps = ep_sorted_global.get((eco, pkg), ())
            keys = pdata["keys"]
            vers = pdata["versions"]
            allowed = pdata["allowed"]
            idx_to_seg = pdata["idx_to_seg"]
            seg_base_risk = pdata["seg_base_risk"]
            ev = pkg_evals.get(pkg)

            closing_segs = None
            if only_closing:
                if ev is None or not ev[2]:
                    cand_cache[ck] = ()
                    return ()
                closing_segs = {idx_to_seg[fok] for fok, _ in ev[2]}

            buckets = {}
            idx0 = bisect_right(keys, c_vk)
            n = pdata["n"]
            for idx in range(idx0, n):
                if not allowed[idx]:
                    continue
                seg_id = idx_to_seg[idx]
                if closing_segs is not None and seg_id not in closing_segs:
                    continue
                vk = keys[idx]
                raw_reqs = parsed_reqs.get((eco, pkg, vk), ())
                ok = True
                for q, _, _ in raw_reqs:
                    if q not in all_pkgs:
                        ok = False
                        break
                if not ok:
                    continue
                req_b = bisect_right(eps, vk) if eps else 0
                sig = (seg_id, req_b, raw_reqs)
                if sig not in buckets:
                    g = idx_gain(pdata, ev, horizon, idx) if ev is not None else -horizon * seg_base_risk[seg_id]
                    buckets[sig] = (vk, vers[idx], idx, raw_reqs, g)

            out = list(buckets.values())
            out.sort(key=lambda x: (-x[4], x[0]))
            res = tuple(out)
            cand_cache[ck] = res
            return res

        def is_single_valid(p, vk, reqs):
            for q, lo, hi in reqs:
                q_vk = vk if q == p else inv_vk[q]
                if not _in_range_vk(q_vk, lo, hi):
                    return False
            inc = cur_rev.get(p)
            if inc:
                for r, (lo, hi) in inc.items():
                    if r != p and not _in_range_vk(vk, lo, hi):
                        return False
            return True

        seen_bundles = {}
        t_dg0 = time.perf_counter()

        def solve_target(target_p, init_cand, mode="gain"):
            t_vk, t_ver, _, t_reqs, t_g = init_cand
            assigned_vk = dict(inv_vk)
            assigned_vk[target_p] = t_vk
            assigned_reqs = {target_p: t_reqs}
            added = [(target_p, t_vk, t_ver, t_g)]
            nodes = [0]

            def dfs(u_set, rem_depth):
                nodes[0] += 1
                if nodes[0] > 350:
                    return None
                forced_bounds = defaultdict(list)
                forced_from = set()

                for u in u_set:
                    for q, lo, hi in assigned_reqs[u]:
                        if q in u_set:
                            if not _in_range_vk(assigned_vk[q], lo, hi):
                                return None
                        elif not _in_range_vk(assigned_vk[q], lo, hi):
                            forced_bounds[q].append((lo, hi))

                for r in all_pkgs - u_set:
                    for q, lo, hi in parsed_reqs.get((eco, r, inv_vk[r]), ()):
                        if q in u_set and not _in_range_vk(assigned_vk[q], lo, hi):
                            forced_from.add(r)
                            break

                forced = set(forced_bounds) | forced_from
                if not forced:
                    return list(added)
                if len(forced) > rem_depth:
                    return None

                best_fpkg = None
                best_opts = None
                for fpkg in forced:
                    bounds = forced_bounds.get(fpkg, ())
                    opts = []
                    for fvk, fver, _, freqs, fg in get_pkg_cands(fpkg, False):
                        if bounds and not all(_in_range_vk(fvk, lo, hi) for lo, hi in bounds):
                            continue
                        ok = True
                        for q, lo, hi in freqs:
                            if q in u_set and not _in_range_vk(assigned_vk[q], lo, hi):
                                ok = False
                                break
                        if not ok:
                            continue
                        for u in u_set:
                            for q, lo, hi in assigned_reqs[u]:
                                if q == fpkg and not _in_range_vk(fvk, lo, hi):
                                    ok = False
                                    break
                            if not ok:
                                break
                        if ok:
                            opts.append((fvk, fver, freqs, fg))
                    if not opts:
                        return None
                    if mode == "min_ver":
                        opts.sort(key=lambda x: x[0])
                    if best_opts is None or len(opts) < len(best_opts):
                        best_fpkg = fpkg
                        best_opts = opts
                        if len(best_opts) == 1:
                            break

                for fvk, fver, freqs, fg in best_opts[:6]:
                    old_vk = assigned_vk[best_fpkg]
                    assigned_vk[best_fpkg] = fvk
                    assigned_reqs[best_fpkg] = freqs
                    added.append((best_fpkg, fvk, fver, fg))
                    res = dfs(u_set | {best_fpkg}, rem_depth - 1)
                    if res is not None:
                        return res
                    added.pop()
                    del assigned_reqs[best_fpkg]
                    assigned_vk[best_fpkg] = old_vk
                return None

            return dfs({target_p}, min(10, len(all_pkgs) - 1))

        for p, ev in pkg_evals.items():
            if time.perf_counter() - t_dg0 > 0.025:
                break
            cands = get_pkg_cands(p, only_closing=True)
            if not cands:
                continue
            single_hits = 0
            bundle_hits = 0
            for cand in cands:
                vk, ver, _, reqs, g = cand
                if is_single_valid(p, vk, reqs):
                    key_b = ((p, vk),)
                    if key_b not in seen_bundles:
                        seen_bundles[key_b] = (((p, vk, ver),), g, True)
                    single_hits += 1
                    if single_hits >= 4:
                        continue
                else:
                    if bundle_hits >= 4:
                        continue
                    sol_gain = solve_target(p, cand, mode="gain")
                    if sol_gain is not None:
                        tot_g = sum(x[3] for x in sol_gain)
                        sol_sorted = sorted(sol_gain, key=lambda x: x[0])
                        key_b = tuple((x[0], x[1]) for x in sol_sorted)
                        b_vers = tuple((x[0], x[1], x[2]) for x in sol_sorted)
                        if key_b not in seen_bundles:
                            seen_bundles[key_b] = (b_vers, tot_g, True)
                    sol_min = solve_target(p, cand, mode="min_ver")
                    if sol_min is not None:
                        tot_g = sum(x[3] for x in sol_min)
                        sol_sorted = sorted(sol_min, key=lambda x: x[0])
                        key_b = tuple((x[0], x[1]) for x in sol_sorted)
                        b_vers = tuple((x[0], x[1], x[2]) for x in sol_sorted)
                        if key_b not in seen_bundles:
                            seen_bundles[key_b] = (b_vers, tot_g, True)
                    if sol_gain is not None or sol_min is not None:
                        bundle_hits += 1
        return list(seen_bundles.values())

    for (eco, inv_sig, horizon, _), members in sg_buckets_req.items():
        _, pkg_rows0, pkg_sigs0, inv_vk0 = members[0]
        pkg_evals = {}
        for p, rows in pkg_rows0.items():
            pdata = get_pkg_data(eco, p)
            if pdata is None:
                continue
            cur_vk = inv_vk0.get(p)
            if cur_vk is None:
                continue
            cur_idx = pdata["pos_map"].get(cur_vk)
            if cur_idx is None:
                continue
            pkg_evals[p] = eval_pkg_signature(pdata, cur_idx, horizon, rows, pkg_sigs0[p])

        if not pkg_evals:
            continue

        bundles = solve_bundles_for_dg(eco, inv_sig, inv_vk0, pkg_evals, horizon)
        if not bundles:
            continue

        if eco == "plain":
            for d, _, _, _ in members:
                crit = float(deployments[d]["criticality"])
                dg_id = len(dep_groups)
                dep_groups.append({
                    "eco": "plain", "deps": [d], "inv_vk": inv_vk0,
                    "total_crit": crit, "horizon": horizon,
                })
                for b_vers, g_per_crit, closes_any in bundles:
                    plain_moves.append((g_per_crit * crit, dg_id, b_vers, closes_any))
        else:
            deps_list = [m[0] for m in members]
            tot_crit = float(sum(deployments[d]["criticality"] for d in deps_list))
            dg_id = len(dep_groups)
            dep_groups.append({
                "eco": eco, "deps": deps_list, "inv_vk": inv_vk0,
                "total_crit": tot_crit, "horizon": horizon,
            })
            for b_vers, g_per_crit, closes_any in bundles:
                b_sig = tuple((p, vk) for p, vk, _ in b_vers)
                bundle_versions_map[(eco, b_sig)] = b_vers
                shared_effects[(eco, b_sig)].append((dg_id, g_per_crit * tot_crit, closes_any))

    # Step 4: Incremental Rule 3 checker & lazy submodular greedy selection.
    dg_cur_vk = [dict(dg["inv_vk"]) for dg in dep_groups]
    dg_upgraded = [{} for _ in dep_groups]

    def dg_rule3_new_pairs(dg_id, eco, new_pairs):
        if eco not in eco_has_reqs:
            return True
        cur_vk_map = dg_cur_vk[dg_id]
        up_map = dg_upgraded[dg_id]
        after_vk = dict(cur_vk_map)
        new_pkgs = set()
        for p, vk, _ in new_pairs:
            after_vk[p] = vk
            new_pkgs.add(p)
        u_pkgs = set(up_map) | new_pkgs
        for p, vk in after_vk.items():
            p_up = p in u_pkgs
            for q, lo, hi in parsed_reqs.get((eco, p, vk), ()):
                if p_up or (q in u_pkgs):
                    q_vk = after_vk.get(q)
                    if q_vk is None or not _in_range_vk(q_vk, lo, hi):
                        return False
        return True

    chosen_shared = {}  # (eco, p, vk) -> ver
    used_slots = 0

    def eval_plain_move(dg_id, b_vers):
        up_map = dg_upgraded[dg_id]
        new_pairs = [item for item in b_vers if item[0] not in up_map]
        if not new_pairs:
            return 0, 0.0, ()
        cost = len(new_pairs)
        if used_slots + cost > slots:
            return 0, -1.0, ()
        if not dg_rule3_new_pairs(dg_id, "plain", new_pairs):
            return 0, -1.0, ()
        if len(new_pairs) == len(b_vers):
            return cost, None, new_pairs
        dg = dep_groups[dg_id]
        d = dg["deps"][0]
        pkg_rows = exp_by_dep[d]["plain"]
        gain = 0.0
        crit = dg["total_crit"]
        h = dg["horizon"]
        for p, vk, _ in new_pairs:
            pdata = get_pkg_data("plain", p)
            if pdata is None:
                continue
            c_idx = pdata["pos_map"].get(dg["inv_vk"][p])
            t_idx = pdata["pos_map"].get(vk)
            if c_idx is None or t_idx is None:
                continue
            rows = pkg_rows.get(p)
            ev = eval_pkg_signature(pdata, c_idx, h, rows) if rows else (0.0, None, ())
            gain += crit * idx_gain(pdata, ev, h, t_idx)
        return cost, gain, new_pairs

    def eval_shared_move(eco, b_sig, eff_list, min_gain=0.0):
        b_vers = bundle_versions_map[(eco, b_sig)]
        best_cost_slots = set()
        applicable_dgs = []
        tot_gain = 0.0
        has_reqs = eco in eco_has_reqs
        for dg_id, full_g, _ in eff_list:
            up_map = dg_upgraded[dg_id]
            new_pairs = []
            conflict = False
            for p, vk, ver in b_vers:
                if p in up_map:
                    if not has_reqs:
                        conflict = True
                        break
                else:
                    new_pairs.append((p, vk, ver))
            if conflict or not new_pairs:
                continue
            if has_reqs and not dg_rule3_new_pairs(dg_id, eco, new_pairs):
                continue
            if len(new_pairs) == len(b_vers):
                g = full_g
            else:
                dg = dep_groups[dg_id]
                d0 = dg["deps"][0]
                pkg_rows = exp_by_dep[d0][eco]
                h = dg["horizon"]
                g = 0.0
                for p, vk, _ in new_pairs:
                    pdata = get_pkg_data(eco, p)
                    if pdata is None:
                        continue
                    c_idx = pdata["pos_map"].get(dg["inv_vk"][p])
                    t_idx = pdata["pos_map"].get(vk)
                    if c_idx is None or t_idx is None:
                        continue
                    rows = pkg_rows.get(p)
                    ev = eval_pkg_signature(pdata, c_idx, h, rows) if rows else (0.0, None, ())
                    g += dg["total_crit"] * idx_gain(pdata, ev, h, t_idx)
            if g <= 0.0 and min_gain >= 0.0:
                continue
            applicable_dgs.append((dg_id, new_pairs, g))
            tot_gain += g
            for p, vk, _ in new_pairs:
                if (eco, p, vk) not in chosen_shared:
                    best_cost_slots.add((eco, p, vk))
        if not applicable_dgs or tot_gain <= min_gain:
            return 0, -1.0, (), ()
        new_slot_count = len(best_cost_slots)
        if used_slots + new_slot_count > slots:
            rem = slots - used_slots
            if rem <= 0:
                return 0, -1.0, (), ()
            kept = []
            cur_new = set()
            kept_gain = 0.0
            for dg_id, new_pairs, g in sorted(applicable_dgs, key=lambda x: -x[2]):
                extra = {(eco, p, vk) for p, vk, _ in new_pairs if (eco, p, vk) not in chosen_shared and (eco, p, vk) not in cur_new}
                if len(cur_new) + len(extra) <= rem and (g > 0.0 or min_gain < 0.0):
                    cur_new |= extra
                    kept.append((dg_id, new_pairs, g))
                    kept_gain += g
            if not kept or kept_gain <= min_gain:
                return 0, -1.0, (), ()
            return len(cur_new), kept_gain, kept, tuple(cur_new)
        return new_slot_count, tot_gain, applicable_dgs, tuple(best_cost_slots)

    heap = []
    plain_fallback = []
    for g, dg_id, b_vers, closes_any in plain_moves:
        cost = len(b_vers)
        if cost <= slots and g > 0.0:
            heapq.heappush(heap, (-g / cost, (0, dg_id, b_vers), 0, (dg_id, b_vers, g)))
        elif closes_any:
            plain_fallback.append((g, dg_id, b_vers))

    shared_fallback = []
    for (eco, b_sig), eff_list in shared_effects.items():
        b_vers = bundle_versions_map[(eco, b_sig)]
        tot_g = sum(g for _, g, _ in eff_list if g > 0.0)
        cost = len(b_vers)
        if cost <= slots and tot_g > 0.0:
            heapq.heappush(heap, (-tot_g / cost, (1, eco, b_sig), 1, (eco, b_sig)))
        else:
            max_g = sum(g for _, g, _ in eff_list)
            shared_fallback.append((max_g, eco, b_sig))

    while heap and used_slots < slots:
        _, tie, kind, payload = heapq.heappop(heap)
        if kind == 0:
            dg_id, b_vers, full_g = payload
            cost, g_val, new_pairs = eval_plain_move(dg_id, b_vers)
            if not new_pairs:
                continue
            g = full_g if g_val is None else g_val
            if g <= 0.0:
                plain_fallback.append((g, dg_id, b_vers))
                continue
            eff = g / cost
            if heap and eff + 1e-9 < -heap[0][0]:
                heapq.heappush(heap, (-eff, tie, 0, (dg_id, b_vers, g)))
                continue
            used_slots += cost
            up_map = dg_upgraded[dg_id]
            cur_map = dg_cur_vk[dg_id]
            for p, vk, ver in new_pairs:
                up_map[p] = (vk, ver)
                cur_map[p] = vk
        else:
            eco, b_sig = payload
            eff_list = shared_effects[(eco, b_sig)]
            cost, tot_g, app_dgs, new_slot_keys = eval_shared_move(eco, b_sig, eff_list, min_gain=0.0)
            if not app_dgs:
                continue
            eff = tot_g / max(0.01, float(cost))
            if heap and eff + 1e-9 < -heap[0][0]:
                heapq.heappush(heap, (-eff, tie, 1, payload))
                continue
            used_slots += cost
            for _, p, vk in new_slot_keys:
                for bp, bvk, bver in bundle_versions_map[(eco, b_sig)]:
                    if bp == p and bvk == vk:
                        chosen_shared[(eco, p, vk)] = bver
                        break
            for dg_id, new_pairs, _ in app_dgs:
                up_map = dg_upgraded[dg_id]
                cur_map = dg_cur_vk[dg_id]
                for p, vk, ver in new_pairs:
                    up_map[p] = (vk, ver)
                    cur_map[p] = vk
                    if (eco, p, vk) not in chosen_shared:
                        chosen_shared[(eco, p, vk)] = ver

    plan_by_dep = defaultdict(dict)
    plan_vk_by_dep = defaultdict(dict)
    for dg_id, dg in enumerate(dep_groups):
        up_map = dg_upgraded[dg_id]
        if not up_map:
            continue
        eco = dg["eco"]
        for d in dg["deps"]:
            pd = plan_by_dep[d]
            pvk = plan_vk_by_dep[d]
            for p, (vk, ver) in up_map.items():
                pd[(eco, p)] = ver
                pvk[(eco, p)] = vk

    # Step 5: Rule 4 completion & deterministic exact witness safety net when used_slots < slots.
    if used_slots < slots:
        rem_items = []
        for g, dg_id, b_vers in plain_fallback:
            rem_items.append((g / max(1, len(b_vers)), 0, dg_id, b_vers))
        for g, eco, b_sig in shared_fallback:
            b_vers = bundle_versions_map[(eco, b_sig)]
            rem_items.append((g / max(1, len(b_vers)), 1, eco, b_sig))
        rem_items.sort(key=lambda x: (-x[0], x[1], str(x[2])))
        for _, kind, a, b in rem_items:
            if used_slots >= slots:
                break
            if kind == 0:
                dg_id, b_vers = a, b
                dg = dep_groups[dg_id]
                d = dg["deps"][0]
                new_pairs = [(p, vk, ver) for p, vk, ver in b_vers if ("plain", p) not in plan_by_dep[d]]
                if not new_pairs or used_slots + len(new_pairs) > slots:
                    continue
                if dg_rule3_new_pairs(dg_id, "plain", new_pairs):
                    used_slots += len(new_pairs)
                    for p, vk, ver in new_pairs:
                        plan_by_dep[d][("plain", p)] = ver
                        plan_vk_by_dep[d][("plain", p)] = vk
                        dg_upgraded[dg_id][p] = (vk, ver)
                        dg_cur_vk[dg_id][p] = vk
            else:
                eco, b_sig = a, b
                eff_list = shared_effects[(eco, b_sig)]
                cost, _, app_dgs, new_slot_keys = eval_shared_move(eco, b_sig, eff_list, min_gain=-1e18)
                if not app_dgs or used_slots + cost > slots:
                    continue
                used_slots += cost
                for _, p, vk in new_slot_keys:
                    for bp, bvk, bver in bundle_versions_map[(eco, b_sig)]:
                        if bp == p and bvk == vk:
                            chosen_shared[(eco, p, vk)] = bver
                            break
                for dg_id, new_pairs, _ in app_dgs:
                    for p, vk, ver in new_pairs:
                        dg_upgraded[dg_id][p] = (vk, ver)
                        dg_cur_vk[dg_id][p] = vk
                        if (eco, p, vk) not in chosen_shared:
                            chosen_shared[(eco, p, vk)] = ver
                        for d in dep_groups[dg_id]["deps"]:
                            plan_by_dep[d][(eco, p)] = ver
                            plan_vk_by_dep[d][(eco, p)] = vk

    if used_slots < slots:
        still_open = []
        for d, eco_map in exp_by_dep.items():
            crit = deployments[d]["criticality"]
            for eco, pkg_rows in eco_map.items():
                for p, rows in pkg_rows.items():
                    if (eco, p) in plan_by_dep[d]:
                        continue
                    w = max(
                        crit * advisories[e["advisory_id"]]["severity"]
                        * (10 if e["exploited"] else 1) * (5 if e["overdue"] else 1)
                        for e in rows
                    )
                    still_open.append((-w, d, eco, p, rows))
        still_open.sort(key=lambda x: (x[0], x[1], x[2], x[3]))

        shared_by_pkg = defaultdict(set)
        for eco_k, p_k, vk_k in chosen_shared:
            shared_by_pkg[(eco_k, p_k)].add(vk_k)

        for _, d, eco, target_p, rows in still_open:
            if used_slots >= slots:
                break
            if (eco, target_p) in plan_by_dep[d]:
                continue
            inv_vk = dep_eco_inv.get((d, eco))
            if inv_vk is None:
                inv_vk = {
                    item["package"]: version_key(eco, item["version"])
                    for item in deployments[d]["packages"]
                    if item["ecosystem"] == eco
                }
                dep_eco_inv[(d, eco)] = inv_vk
            pdata_t = get_pkg_data(eco, target_p)
            if pdata_t is None or target_p not in inv_vk:
                continue
            cur_vk_t = inv_vk[target_p]
            cur_idx_t = pdata_t["pos_map"].get(cur_vk_t)
            if cur_idx_t is None:
                continue
            ev_t = eval_pkg_signature(pdata_t, cur_idx_t, dep_gap[d] + LOOKAHEAD_EXTRA, rows)
            if not ev_t[2]:
                continue

            fixed_pkgs = {pkg: vk for (ec, pkg), vk in plan_vk_by_dep[d].items() if ec == eco}
            rem_sl_total = slots - used_slots
            all_pkgs = set(inv_vk)
            closing_segs = {pdata_t["idx_to_seg"][fok] for fok, _ in ev_t[2]}
            cands_w = {}

            def w_cands(pkg):
                if pkg in cands_w:
                    return cands_w[pkg]
                pdata = get_pkg_data(eco, pkg)
                if pdata is None:
                    cands_w[pkg] = ()
                    return ()
                cvk = inv_vk[pkg]
                keys = pdata["keys"]
                vers = pdata["versions"]
                allowed = pdata["allowed"]
                idx_to_seg = pdata["idx_to_seg"]
                eps = ep_sorted_global.get((eco, pkg), ())
                sh_s = shared_by_pkg[(eco, pkg)] if eco != "plain" else ()
                seen = set()
                out = []
                for idx in range(bisect_right(keys, cvk), pdata["n"]):
                    if not allowed[idx]:
                        continue
                    if pkg == target_p and idx_to_seg[idx] not in closing_segs:
                        continue
                    vk = keys[idx]
                    raw_reqs = parsed_reqs.get((eco, pkg, vk), ())
                    if any(q not in all_pkgs for q, _, _ in raw_reqs):
                        continue
                    in_sh = 1 if (eco != "plain" and vk in sh_s) else 0
                    req_b = bisect_right(eps, vk) if eps else 0
                    sig = (in_sh, req_b, raw_reqs)
                    if sig not in seen:
                        seen.add(sig)
                        out.append((vk, vers[idx], raw_reqs, 0 if in_sh else 1))
                out.sort(key=lambda x: (x[3], x[0]))
                cands_w[pkg] = tuple(out)
                return cands_w[pkg]

            tc = w_cands(target_p)
            if not tc:
                continue

            assigned_vk = dict(inv_vk)
            assigned_vk.update(fixed_pkgs)
            assigned_reqs = {}
            added_w = []
            max_k = len(all_pkgs) - len(fixed_pkgs)
            if eco == "plain":
                max_k = min(max_k, rem_sl_total)

            def w_solve(u_pkgs, rem_k, rem_sl):
                forced_bounds = defaultdict(list)
                forced_from = set()
                for u in u_pkgs:
                    reqs = assigned_reqs[u] if u in assigned_reqs else parsed_reqs.get((eco, u, assigned_vk[u]), ())
                    for q, lo, hi in reqs:
                        if q in u_pkgs:
                            if not _in_range_vk(assigned_vk[q], lo, hi):
                                return None
                        elif not _in_range_vk(assigned_vk[q], lo, hi):
                            forced_bounds[q].append((lo, hi))
                for r in all_pkgs - u_pkgs:
                    for q, lo, hi in parsed_reqs.get((eco, r, assigned_vk[r]), ()):
                        if q in u_pkgs and not _in_range_vk(assigned_vk[q], lo, hi):
                            forced_from.add(r)
                            break
                forced = set(forced_bounds) | forced_from
                if not forced:
                    return list(added_w)
                if len(forced) > rem_k or (eco == "plain" and len(forced) > rem_sl):
                    return None
                best_f = None
                best_o = None
                for fp in forced:
                    bounds = forced_bounds.get(fp, ())
                    opts = []
                    for fvk, fver, freqs, fcost in w_cands(fp):
                        if fcost > rem_sl:
                            continue
                        if bounds and not all(_in_range_vk(fvk, lo, hi) for lo, hi in bounds):
                            continue
                        ok = True
                        for q, lo, hi in freqs:
                            if q in u_pkgs and not _in_range_vk(assigned_vk[q], lo, hi):
                                ok = False
                                break
                        if not ok:
                            continue
                        for u in u_pkgs:
                            ureqs = assigned_reqs[u] if u in assigned_reqs else parsed_reqs.get((eco, u, assigned_vk[u]), ())
                            for q, lo, hi in ureqs:
                                if q == fp and not _in_range_vk(fvk, lo, hi):
                                    ok = False
                                    break
                            if not ok:
                                break
                        if ok:
                            opts.append((fvk, fver, freqs, fcost))
                    if not opts:
                        return None
                    if best_o is None or len(opts) < len(best_o):
                        best_f = fp
                        best_o = opts
                        if len(best_o) == 1:
                            break
                for fvk, fver, freqs, fcost in best_o:
                    old_vk = assigned_vk[best_f]
                    assigned_vk[best_f] = fvk
                    assigned_reqs[best_f] = freqs
                    added_w.append((best_f, fvk, fver, fcost))
                    res = w_solve(u_pkgs | {best_f}, rem_k - 1, rem_sl - fcost)
                    if res is not None:
                        return res
                    added_w.pop()
                    del assigned_reqs[best_f]
                    assigned_vk[best_f] = old_vk
                return None

            base_u = set(fixed_pkgs)
            found = None
            for limit_k in range(1, max_k + 1):
                for tvk, tver, treqs, tcost in tc:
                    if tcost > rem_sl_total:
                        continue
                    old_t = assigned_vk[target_p]
                    assigned_vk[target_p] = tvk
                    assigned_reqs[target_p] = treqs
                    added_w.append((target_p, tvk, tver, tcost))
                    found = w_solve(base_u | {target_p}, limit_k - 1, rem_sl_total - tcost)
                    if found is not None:
                        break
                    added_w.pop()
                    del assigned_reqs[target_p]
                    assigned_vk[target_p] = old_t
                if found is not None:
                    break

            if found is not None:
                for p_add, vk_add, ver_add, _ in found:
                    plan_by_dep[d][(eco, p_add)] = ver_add
                    plan_vk_by_dep[d][(eco, p_add)] = vk_add
                    if eco == "plain":
                        used_slots += 1
                    else:
                        if vk_add not in shared_by_pkg[(eco, p_add)]:
                            shared_by_pkg[(eco, p_add)].add(vk_add)
                            used_slots += 1
                            chosen_shared[(eco, p_add, vk_add)] = ver_add

    # Step 6: Materialize sorted upgrade list.
    result = []
    for d, up_map in plan_by_dep.items():
        for (eco, p), ver in up_map.items():
            result.append({
                "deployment_id": d,
                "ecosystem": eco,
                "package": p,
                "version": ver,
            })
    result.sort(key=lambda u: (u["deployment_id"], u["ecosystem"], u["package"]))
    return result
