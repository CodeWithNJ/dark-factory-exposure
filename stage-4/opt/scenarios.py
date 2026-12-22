"""Generated, adversarial, and max-scale Stage 4 scenarios."""
import random


def _ver(eco, major, minor=0, patch=0, pre=None):
    if eco == "plain":
        return f"{major}.{minor}.{patch}"
    if eco == "wren":
        return f"{major}.{minor}.{patch}" + (f"-{pre}" if pre else "")
    if eco == "heron":
        return f"{major}.{minor}" + (f".{patch}" if patch else "") + (f"{pre}" if pre else "")
    return f"{major}.{minor}" + (f"-{patch}" if patch else "")


def scenario_spec_example():
    """Exact example from stage-3.md: libz + api + worker co-upgrade, 3 slots vs 2 slots."""
    deps = [
        {"deployment_id": "d_3slots", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d_2slots", "team_id": "t1", "criticality": 4, "windows": [1]},
    ]
    ev = {
        0: {
            "releases": [
                ("wren", "libz", "1.0.0", []),
                ("wren", "libz", "1.1.0", []),
                ("wren", "libz", "2.0.0", []),
                ("wren", "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
                ("wren", "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
                ("wren", "worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]),
                ("wren", "worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]),
            ],
            "advisories": [
                {"advisory_id": "A_LIBZ", "ecosystem": "wren", "package": "libz",
                 "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 90, "likelihood": 500},
            ],
            "scans": [
                ("d_3slots", [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                ]),
                ("d_2slots", [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                ]),
            ],
        }
    }
    return {
        "name": "spec_co_upgrade_example",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {0: 3, 1: 2, 2: 3},
        "num_days": 4,
    }


def scenario_accepted_expiry_gap():
    """Stage 4: accepted exposures expiring inside a weekly window gap + shared-slot opportunities."""
    deps = []
    for i in range(8):
        deps.append({
            "deployment_id": f"d_gap_{i:02d}",
            "team_id": f"t{i % 2}",
            "criticality": 5,
            "windows": [0],  # Only day 0, 7, 14, 21, ...
        })
    for i in range(6):
        deps.append({
            "deployment_id": f"d_daily_{i:02d}",
            "team_id": f"t{i % 2}",
            "criticality": 2,
            "windows": [0, 1, 2, 3, 4, 5, 6],
        })
    ev = {
        0: {
            "releases": [
                ("heron", "libz", "1.0", []),
                ("heron", "libz", "2.0", []),
                ("plain", "openssl", "1.0.0", []),
                ("plain", "openssl", "1.1.0", []),
            ],
            "advisories": [
                {"advisory_id": "A_HERON", "ecosystem": "heron", "package": "libz",
                 "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 95, "likelihood": 600},
                {"advisory_id": "A_PLAIN", "ecosystem": "plain", "package": "openssl",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 200},
            ],
            "scans": (
                [(f"d_gap_{i:02d}", [{"ecosystem": "heron", "package": "libz", "version": "1.0"},
                                     {"ecosystem": "plain", "package": "openssl", "version": "1.0.0"}]) for i in range(8)]
                + [(f"d_daily_{i:02d}", [{"ecosystem": "heron", "package": "libz", "version": "1.0"},
                                         {"ecosystem": "plain", "package": "openssl", "version": "1.0.0"}]) for i in range(6)]
            ),
            # Accepted until day 8: still accepted on day 7 window, expires on day 9 before day 14 window!
            "acceptances": [(f"d_gap_{i:02d}", "A_HERON", 8) for i in range(8)],
        },
        # On day 7, plain openssl is unaccepted on d_daily; A_HERON is accepted on d_gap until day 8.
        # On day 8, A_HERON is exploited since day 6!
        8: {
            "exploited": [("A_HERON", 6)],
        },
    }
    return {
        "name": "stage4_accepted_expiry_gap",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: 2 for d in range(1, 22)},
        "num_days": 22,
    }


def scenario_amendments_withdrawals_and_failures():
    """Stage 4: amended severity & ranges, withdrawals, late scans, and 20% upgrade failures."""
    deps = [
        {"deployment_id": f"d{i:02d}", "team_id": f"t{i % 3}",
         "criticality": 5 - (i % 4), "windows": [i % 7, (i + 3) % 7]}
        for i in range(20)
    ]
    ev = {
        0: {
            "releases": [
                ("wren", "core", "1.0.0", []),
                ("wren", "core", "1.1.0", []),
                ("wren", "core", "2.0.0", []),
                ("wren", "web", "1.0.0", [{"package": "core", "range": {"introduced": "1.0.0", "fixed": "1.2.0"}}]),
                ("wren", "web", "2.0.0", [{"package": "core", "range": {"introduced": "1.1.0", "fixed": None}}]),
                ("crane", "curl", "1.0-1", []),
                ("crane", "curl", "2.0-1", []),
            ],
            "advisories": [
                {"advisory_id": "A_LOW_THEN_CRIT", "ecosystem": "wren", "package": "core",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 30, "likelihood": 100},
                {"advisory_id": "A_WITHDRAWN", "ecosystem": "crane", "package": "curl",
                 "ranges": [{"introduced": "1.0-1", "fixed": "2.0-1"}], "severity": 95, "likelihood": 900},
            ],
            "scans": [
                (f"d{i:02d}", [
                    {"ecosystem": "wren", "package": "core", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "web", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "curl", "version": "1.0-1"},
                ])
                for i in range(20)
            ],
        },
        3: {
            # Withdraw A_WITHDRAWN before wasting more slots; amend A_LOW_THEN_CRIT to severity 95 + wider range
            "withdrawals": ["A_WITHDRAWN"],
            "amendments": [
                ("A_LOW_THEN_CRIT", [{"introduced": "1.0.0", "fixed": "2.0.0"}], 95),
            ],
        },
        6: {
            "exploited": [("A_LOW_THEN_CRIT", 4)],
            "acceptances": [(f"d{i:02d}", "A_LOW_THEN_CRIT", 10) for i in range(0, 10)],
        },
        12: {
            # Late scan from day 2 saying d19 actually upgraded curl on day 2
            "late_scans": [
                ("d19", [
                    {"ecosystem": "wren", "package": "core", "version": "1.0.0"},
                    {"ecosystem": "wren", "package": "web", "version": "1.0.0"},
                    {"ecosystem": "crane", "package": "curl", "version": "2.0-1"},
                ], 2),
            ],
        },
    }
    return {
        "name": "stage4_amend_withdraw_fail",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: 2 for d in range(1, 30)},
        "num_days": 30,
        "upgrade_fail_prob": 0.20,
        "fail_seed": 777,
    }


def generate_stage4_random_quarter(seed, num_deps=100, num_pkgs=32, num_days=90, slots_per_day=5,
                                    dep_density=0.55, fail_prob=0.12):
    rng = random.Random(seed)
    ecos = ("plain", "wren", "heron", "crane")
    deps = []
    for i in range(num_deps):
        w_count = rng.choice([1, 2, 2, 3, 7])
        wins = list(range(7)) if w_count == 7 else sorted(rng.sample(range(7), w_count))
        deps.append({
            "deployment_id": f"d{i:03d}",
            "team_id": f"t{i % 15:02d}",
            "criticality": rng.randint(1, 5),
            "windows": wins,
        })

    by_eco = {e: [] for e in ecos}
    pkg_defs = []
    for p in range(num_pkgs):
        eco = ecos[p % 4]
        name = f"pkg{p:03d}"
        by_eco[eco].append(name)
        pkg_defs.append((eco, name))

    ev = {}

    def add_ev(day, kind, item):
        ev.setdefault(day, {}).setdefault(kind, []).append(item)

    pkg_vers = {}
    for eco, pkg in pkg_defs:
        vers = []
        for m in range(1, 9):
            if eco == "wren" and m in (3, 6):
                vers.append(_ver(eco, m, 0, 0, "rc.1"))
            elif eco == "heron" and m in (3, 6):
                vers.append(_ver(eco, m, 0, 0, "rc1"))
            vers.append(_ver(eco, m))
        pkg_vers[(eco, pkg)] = vers

    for eco, names in by_eco.items():
        for idx, pkg in enumerate(names):
            vers = pkg_vers[(eco, pkg)]
            candidates = names[idx + 1:]
            deps_for_pkg = []
            if candidates and rng.random() < dep_density:
                k = rng.randint(1, min(2, len(candidates)))
                deps_for_pkg = rng.sample(candidates, k)

            for v_i, v in enumerate(vers):
                reqs = []
                for dep_pkg in deps_for_pkg:
                    d_vers = pkg_vers[(eco, dep_pkg)]
                    if v_i < 2:
                        reqs.append({"package": dep_pkg, "range": {"introduced": d_vers[0], "fixed": d_vers[3]}})
                    elif v_i < 5:
                        reqs.append({"package": dep_pkg, "range": {"introduced": d_vers[2], "fixed": d_vers[6]}})
                    else:
                        reqs.append({"package": dep_pkg, "range": {"introduced": d_vers[4], "fixed": None}})
                pub_day = 0 if v_i < 5 else rng.randint(5, max(6, num_days // 2))
                add_ev(pub_day, "releases", (eco, pkg, v, reqs))

    direct_deps = {}
    for day_ev in ev.values():
        for eco, pkg, v, reqs in day_ev.get("releases", ()):
            if v == pkg_vers[(eco, pkg)][0]:
                direct_deps[(eco, pkg)] = [r["package"] for r in reqs]

    for dep in deps:
        chosen = set(rng.sample(pkg_defs, rng.randint(8, min(16, num_pkgs))))
        queue = list(chosen)
        while queue and len(chosen) < min(26, num_pkgs):
            eco, pkg = queue.pop()
            for rp in direct_deps.get((eco, pkg), ()):
                if (eco, rp) not in chosen:
                    chosen.add((eco, rp))
                    queue.append((eco, rp))
        pkgs = [{"ecosystem": eco, "package": pkg, "version": pkg_vers[(eco, pkg)][0]} for eco, pkg in sorted(chosen)]
        add_ev(0, "scans", (dep["deployment_id"], pkgs))

    num_advs = num_pkgs * 4
    adv_records = []
    for a in range(num_advs):
        eco, pkg = rng.choice(pkg_defs)
        vers = pkg_vers[(eco, pkg)]
        i_idx = rng.randint(0, 1)
        f_idx = rng.randint(i_idx + 2, len(vers) - 1) if rng.random() < 0.88 else None
        pub_day = 0 if a < num_pkgs else rng.randint(1, num_days - 12)
        sev = rng.choice([25, 45, 65, 75, 85, 92, 98])
        lik = rng.randint(20, 950)
        aid = f"A{a:04d}"
        adv_records.append((aid, eco, pkg, vers, i_idx, f_idx, pub_day, lik))
        add_ev(pub_day, "advisories", {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": [{"introduced": vers[i_idx], "fixed": vers[f_idx] if f_idx is not None else None}],
            "severity": sev,
            "likelihood": lik,
        })

    withdrawn_set = set()
    for aid, eco, pkg, vers, i_idx, f_idx, pub_day, lik in adv_records:
        if pub_day + 5 < num_days and rng.random() < 0.08:
            wd_day = rng.randint(pub_day + 2, min(num_days - 2, pub_day + 20))
            add_ev(wd_day, "withdrawals", aid)
            withdrawn_set.add(aid)
            continue
        if pub_day + 4 < num_days and rng.random() < 0.20:
            am_day = rng.randint(pub_day + 1, min(num_days - 2, pub_day + 15))
            new_sev = rng.choice([30, 75, 94])
            new_f = min(len(vers) - 1, (f_idx or len(vers) - 2) + 1)
            add_ev(am_day, "amendments", (
                aid,
                [{"introduced": vers[i_idx], "fixed": vers[new_f]}],
                new_sev,
            ))
        if rng.random() < (lik / 2200.0) and pub_day + 3 < num_days:
            ex_day = rng.randint(pub_day + 2, num_days - 1)
            since = max(pub_day, ex_day - rng.randint(0, 4))
            add_ev(ex_day, "exploited", (aid, since))

    # Acceptances covering subsets of deployments for 3..25 days
    for _ in range(max(4, num_deps // 4)):
        d = rng.choice(deps)["deployment_id"]
        aid, _, _, _, _, _, pub_day, _ = rng.choice(adv_records)
        if aid in withdrawn_set or pub_day + 4 >= num_days:
            continue
        acc_day = rng.randint(pub_day + 1, num_days - 4)
        until = min(num_days - 1, acc_day + rng.randint(3, 25))
        add_ev(acc_day, "acceptances", (d, aid, until))

    for _ in range(max(2, num_pkgs // 6)):
        eco, pkg = rng.choice(pkg_defs)
        v = rng.choice(pkg_vers[(eco, pkg)][3:5])
        add_ev(rng.randint(2, num_days // 2), "yanks", (eco, pkg, v))
    for _ in range(max(2, num_deps // 10)):
        d = rng.choice(deps)["deployment_id"]
        d_day = rng.randint(1, num_days - 10)
        add_ev(d_day, "freezes", (d, d_day + 1, min(num_days - 1, d_day + rng.randint(3, 8))))

    return {
        "name": f"s4_rand_s{seed}_d{num_deps}_sl{slots_per_day}",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: slots_per_day for d in range(1, num_days)},
        "num_days": num_days,
        "upgrade_fail_prob": fail_prob,
        "fail_seed": seed + 1000,
    }


def generate_dense_max_scale_stage4():
    """Max data volume (300 deps x 600 advs = 180k exposures) with Stage 4 acceptances."""
    deps = [
        {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}",
         "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
        for i in range(300)
    ]
    ecos = ("plain", "wren", "heron", "crane")
    ev = {0: {"releases": [], "scans": [], "advisories": [], "acceptances": []}}

    def ver_str(eco, v):
        return f"{v}.0.0" if eco in ("plain", "wren") else (f"{v}.0" if eco == "heron" else f"{v}.0-1")

    by_eco_idx = {e: [p for p in range(30) if ecos[p % 4] == e] for e in ecos}
    for p in range(100):
        eco = ecos[p % 4]
        chain_next = None
        if p < 30:
            group = by_eco_idx[eco]
            pos = group.index(p)
            if pos + 1 < len(group):
                chain_next = f"pkg{group[pos + 1]:02d}"
        for v in range(1, 31):
            reqs = []
            if chain_next is not None:
                if v < 5:
                    reqs.append({"package": chain_next, "range": {"introduced": ver_str(eco, 1), "fixed": ver_str(eco, 10)}})
                else:
                    reqs.append({"package": chain_next, "range": {"introduced": ver_str(eco, 5), "fixed": None}})
            ev[0]["releases"].append((eco, f"pkg{p:02d}", ver_str(eco, v), reqs))

    pkgs = [{"ecosystem": ecos[p % 4], "package": f"pkg{p:02d}", "version": ver_str(ecos[p % 4], 1)} for p in range(30)]
    for i in range(300):
        ev[0]["scans"].append((f"d{i:03d}", pkgs))

    for a in range(600):
        p = a % 30
        eco = ecos[p % 4]
        ev[0]["advisories"].append({
            "advisory_id": f"A{a:03d}",
            "ecosystem": eco,
            "package": f"pkg{p:02d}",
            "ranges": [{"introduced": ver_str(eco, 1), "fixed": ver_str(eco, 5 + (a % 10))}],
            "severity": (a % 100) + 1,
            "likelihood": (a * 17) % 1001,
        })

    # Accept 25% of pairs (some expiring at day 10, some at day 30)
    for i in range(0, 300, 2):
        for a in range(0, 600, 2):
            ev[0]["acceptances"].append((f"d{i:03d}", f"A{a:03d}", 10 if (a % 4 == 0) else 30))

    return {
        "name": "dense_180k_s4_max_scale",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {10: 50, 11: 100},
        "num_days": 12,
    }


def all_scenarios():
    return [
        scenario_spec_example(),
        scenario_accepted_expiry_gap(),
        scenario_amendments_withdrawals_and_failures(),
        generate_stage4_random_quarter(101, num_deps=60, num_pkgs=24, num_days=60, slots_per_day=3),
        generate_stage4_random_quarter(202, num_deps=80, num_pkgs=32, num_days=90, slots_per_day=5),
        generate_stage4_random_quarter(303, num_deps=120, num_pkgs=40, num_days=90, slots_per_day=8),
        generate_stage4_random_quarter(404, num_deps=150, num_pkgs=50, num_days=120, slots_per_day=10),
        generate_stage4_random_quarter(505, num_deps=100, num_pkgs=30, num_days=180, slots_per_day=4),
        generate_dense_max_scale_stage4(),
    ]
