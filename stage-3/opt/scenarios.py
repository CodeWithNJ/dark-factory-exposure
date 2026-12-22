"""Generated, adversarial, and max-scale Stage 3 scenarios with package dependencies."""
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


def scenario_dep_traps_and_shared_couplings():
    """Adversarial: dead-end latest version (missing dep), shared-slot coupling vs cheap singletons."""
    deps = []
    # 15 deployments with coupled wren stack (libz + client), where client 2.0.0 allows libz >= 1.1.0
    for i in range(15):
        deps.append({
            "deployment_id": f"d_coupled_{i:02d}",
            "team_id": f"t{i % 3}",
            "criticality": 2,
            "windows": [0, 1, 2, 3, 4, 5, 6],
        })
    # 4 plain deployments with singleton high-crit exposures
    for i in range(4):
        deps.append({
            "deployment_id": f"d_plain_{i:02d}",
            "team_id": "t0",
            "criticality": 5,
            "windows": [0, 1, 2, 3, 4, 5, 6],
        })
    ev = {
        0: {
            "releases": [
                ("wren", "libz", "1.0.0", []),
                ("wren", "libz", "1.1.0", []),
                # 2.0.0 requires "metrics" which deployments don't run -> dead end!
                ("wren", "libz", "2.0.0", [{"package": "metrics", "range": {"introduced": "1.0.0", "fixed": None}}]),
                ("wren", "client", "1.0.0", [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.1.0"}}]),
                ("wren", "client", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]),
                ("plain", "openssl", "1.0.0", []),
                ("plain", "openssl", "1.1.0", []),
            ],
            "advisories": [
                {"advisory_id": "A_WREN", "ecosystem": "wren", "package": "libz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 80, "likelihood": 400},
                {"advisory_id": "A_PLAIN", "ecosystem": "plain", "package": "openssl",
                 "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 85, "likelihood": 400},
            ],
            "scans": [],
        }
    }
    for i in range(15):
        ev[0]["scans"].append((f"d_coupled_{i:02d}", [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "client", "version": "1.0.0"},
        ]))
    for i in range(4):
        ev[0]["scans"].append((f"d_plain_{i:02d}", [
            {"ecosystem": "plain", "package": "openssl", "version": "1.0.0"},
        ]))
    return {
        "name": "dep_traps_and_shared_couplings",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: 2 for d in range(1, 15)},
        "num_days": 15,
    }


def scenario_diamond_chain_and_cycles():
    """Chain A->B->C->D, cycle X<->Y, and version equivalence with requirements."""
    deps = [
        {"deployment_id": f"d{i:02d}", "team_id": "t1", "criticality": 5 - (i % 4),
         "windows": [0, 1, 2, 3, 4, 5, 6]}
        for i in range(12)
    ]
    ev = {
        0: {
            "releases": [
                ("heron", "d", "1.0", []),
                ("heron", "d", "2.0", []),
                ("heron", "c", "1.0", [{"package": "d", "range": {"introduced": "1.0", "fixed": "2.0"}}]),
                ("heron", "c", "2.0", [{"package": "d", "range": {"introduced": "2.0", "fixed": None}}]),
                ("heron", "b", "1.0", [{"package": "c", "range": {"introduced": "1.0", "fixed": "2.0"}}]),
                ("heron", "b", "2.0", [{"package": "c", "range": {"introduced": "2.0", "fixed": None}}]),
                ("heron", "a", "1.0", [{"package": "b", "range": {"introduced": "1.0", "fixed": "2.0"}}]),
                ("heron", "a", "2.0", [{"package": "b", "range": {"introduced": "2.0", "fixed": None}}]),
                # Mutual cycle X <-> Y
                ("heron", "x", "1.0", [{"package": "y", "range": {"introduced": "1.0", "fixed": "2.0"}}]),
                ("heron", "x", "2.0", [{"package": "y", "range": {"introduced": "2.0", "fixed": None}}]),
                ("heron", "y", "1.0", [{"package": "x", "range": {"introduced": "1.0", "fixed": "2.0"}}]),
                ("heron", "y", "2.0", [{"package": "x", "range": {"introduced": "2.0", "fixed": None}}]),
            ],
            "advisories": [
                {"advisory_id": "ADV_D", "ecosystem": "heron", "package": "d",
                 "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 95, "likelihood": 600},
                {"advisory_id": "ADV_X", "ecosystem": "heron", "package": "x",
                 "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 70, "likelihood": 200},
            ],
            "scans": [
                (f"d{i:02d}", [
                    {"ecosystem": "heron", "package": "a", "version": "1.0.0"},
                    {"ecosystem": "heron", "package": "b", "version": "1.0"},
                    {"ecosystem": "heron", "package": "c", "version": "1.0"},
                    {"ecosystem": "heron", "package": "d", "version": "1.0"},
                    {"ecosystem": "heron", "package": "x", "version": "1.0"},
                    {"ecosystem": "heron", "package": "y", "version": "1.0"},
                ])
                for i in range(12)
            ],
        }
    }
    return {
        "name": "diamond_chain_and_cycles",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {1: 3, 2: 4, 3: 4, 4: 4},
        "num_days": 8,
    }


def generate_random_quarter(seed, num_deps=80, num_pkgs=32, num_days=90, slots_per_day=5, dep_density=0.35):
    rng = random.Random(seed)
    ecosystems = ("plain", "wren", "heron", "crane")
    deps = []
    for i in range(num_deps):
        if rng.random() < 0.35:
            wins = sorted(rng.sample(range(7), rng.randint(1, 2)))
        elif rng.random() < 0.65:
            wins = sorted(rng.sample(range(7), rng.randint(2, 4)))
        else:
            wins = [0, 1, 2, 3, 4, 5, 6]
        deps.append({
            "deployment_id": f"d{i:03d}",
            "team_id": f"t{i % 10}",
            "criticality": rng.randint(1, 5),
            "windows": wins,
        })

    # Group packages by ecosystem so requirements stay inside an ecosystem
    pkg_defs = []
    by_eco = {e: [] for e in ecosystems}
    for p in range(num_pkgs):
        eco = ecosystems[p % 4]
        name = f"pkg-{p:02d}"
        pkg_defs.append((eco, name))
        by_eco[eco].append(name)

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

    # Build layered DAG dependencies within each ecosystem
    # Order packages in each ecosystem; earlier packages can depend on later (lower-layer) packages
    for eco, names in by_eco.items():
        for idx, pkg in enumerate(names):
            vers = pkg_vers[(eco, pkg)]
            # Choose 0..2 dependencies among downstream packages in the same ecosystem
            candidates = names[idx + 1:]
            deps_for_pkg = []
            if candidates and rng.random() < dep_density:
                k = rng.randint(1, min(2, len(candidates)))
                deps_for_pkg = rng.sample(candidates, k)

            for v_i, v in enumerate(vers):
                reqs = []
                for dep_pkg in deps_for_pkg:
                    d_vers = pkg_vers[(eco, dep_pkg)]
                    # Lower versions require older dep_pkg; newer versions allow/require newer dep_pkg
                    if v_i < 2:
                        reqs.append({
                            "package": dep_pkg,
                            "range": {"introduced": d_vers[0], "fixed": d_vers[3]},
                        })
                    elif v_i < 5:
                        reqs.append({
                            "package": dep_pkg,
                            "range": {"introduced": d_vers[2], "fixed": d_vers[6]},
                        })
                    else:
                        reqs.append({
                            "package": dep_pkg,
                            "range": {"introduced": d_vers[4], "fixed": None},
                        })
                pub_day = 0 if v_i < 5 else rng.randint(5, max(6, num_days // 2))
                add_ev(pub_day, "releases", (eco, pkg, v, reqs))

    # Initial scans on day 0: ensure dependencies are included so deployments start valid!
    # Map (eco, pkg) -> direct dependencies
    direct_deps = {}
    for day_ev in ev.values():
        for eco, pkg, v, reqs in day_ev.get("releases", ()):
            if v == pkg_vers[(eco, pkg)][0]:
                direct_deps[(eco, pkg)] = [r["package"] for r in reqs]

    for dep in deps:
        chosen = set(rng.sample(pkg_defs, rng.randint(8, min(16, num_pkgs))))
        # Close under dependencies so deployments actually run required packages
        queue = list(chosen)
        while queue and len(chosen) < min(26, num_pkgs):
            eco, pkg = queue.pop()
            for rp in direct_deps.get((eco, pkg), ()):
                if (eco, rp) not in chosen:
                    chosen.add((eco, rp))
                    queue.append((eco, rp))
        pkgs = []
        for eco, pkg in sorted(chosen):
            v = pkg_vers[(eco, pkg)][0]
            pkgs.append({"ecosystem": eco, "package": pkg, "version": v})
        add_ev(0, "scans", (dep["deployment_id"], pkgs))

    num_advs = num_pkgs * 4
    adv_ids = []
    for a in range(num_advs):
        eco, pkg = rng.choice(pkg_defs)
        vers = pkg_vers[(eco, pkg)]
        i_idx = rng.randint(0, 1)
        f_idx = rng.randint(i_idx + 2, len(vers) - 1) if rng.random() < 0.88 else None
        pub_day = 0 if a < num_pkgs else rng.randint(1, num_days - 10)
        sev = rng.choice([25, 45, 65, 75, 85, 92, 98])
        lik = rng.randint(20, 950)
        aid = f"A{a:04d}"
        adv_ids.append((aid, pub_day, lik))
        add_ev(pub_day, "advisories", {
            "advisory_id": aid,
            "ecosystem": eco,
            "package": pkg,
            "ranges": [{"introduced": vers[i_idx], "fixed": vers[f_idx] if f_idx is not None else None}],
            "severity": sev,
            "likelihood": lik,
        })

    for aid, pub_day, lik in adv_ids:
        if rng.random() < (lik / 2500.0) and pub_day + 2 < num_days:
            add_ev(rng.randint(pub_day + 1, num_days - 1), "exploited", aid)

    for _ in range(max(2, num_pkgs // 6)):
        eco, pkg = rng.choice(pkg_defs)
        v = rng.choice(pkg_vers[(eco, pkg)][3:5])
        add_ev(rng.randint(2, num_days // 2), "yanks", (eco, pkg, v))
    for _ in range(max(2, num_deps // 10)):
        d = rng.choice(deps)["deployment_id"]
        d_day = rng.randint(1, num_days - 10)
        add_ev(d_day, "freezes", (d, d_day + 1, min(num_days - 1, d_day + rng.randint(3, 8))))

    return {
        "name": f"random_s{seed}_d{num_deps}_slots{slots_per_day}",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: slots_per_day for d in range(1, num_days)},
        "num_days": num_days,
    }


def generate_dense_max_scale_snapshot():
    """Max data volume from A 2 with dependencies: 300 deps, 100 pkgs (30/dep), 3000 releases, 600 advisories -> 180k exposures."""
    deps = [
        {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}",
         "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
        for i in range(300)
    ]
    ecos = ("plain", "wren", "heron", "crane")
    ev = {0: {"releases": [], "scans": [], "advisories": []}}

    def ver_str(eco, v):
        return f"{v}.0.0" if eco in ("plain", "wren") else (f"{v}.0" if eco == "heron" else f"{v}.0-1")

    # 100 packages, 30 releases each = 3,000 releases
    # First 30 packages are on all 300 deployments; add chains within each ecosystem among those 30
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

    pkgs = [
        {"ecosystem": ecos[p % 4], "package": f"pkg{p:02d}", "version": ver_str(ecos[p % 4], 1)}
        for p in range(30)
    ]
    for i in range(300):
        ev[0]["scans"].append((f"d{i:03d}", pkgs))

    for a in range(600):
        p = a % 30
        eco = ecos[p % 4]
        intro = ver_str(eco, 1)
        fixed = ver_str(eco, 5 + (a % 10))
        ev[0]["advisories"].append({
            "advisory_id": f"A{a:03d}",
            "ecosystem": eco,
            "package": f"pkg{p:02d}",
            "ranges": [{"introduced": intro, "fixed": fixed}],
            "severity": (a % 100) + 1,
            "likelihood": (a * 17) % 1001,
        })
    return {
        "name": "dense_180k_max_scale",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {10: 50, 11: 100},
        "num_days": 12,
    }


def all_scenarios():
    return [
        scenario_spec_example(),
        scenario_dep_traps_and_shared_couplings(),
        scenario_diamond_chain_and_cycles(),
        generate_random_quarter(101, num_deps=60, num_pkgs=24, num_days=60, slots_per_day=3),
        generate_random_quarter(202, num_deps=80, num_pkgs=32, num_days=90, slots_per_day=5),
        generate_random_quarter(303, num_deps=120, num_pkgs=40, num_days=90, slots_per_day=8),
        generate_random_quarter(404, num_deps=150, num_pkgs=50, num_days=120, slots_per_day=10),
        generate_random_quarter(505, num_deps=100, num_pkgs=30, num_days=180, slots_per_day=4),
        generate_dense_max_scale_snapshot(),
    ]
