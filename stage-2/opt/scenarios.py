"""Generated, adversarial, and max-scale Stage 2 scenarios for benchmarking."""
import random


def _ver(eco, major, minor=0, patch=0, pre=None):
    if eco == "plain":
        return f"{major}.{minor}.{patch}"
    if eco == "wren":
        return f"{major}.{minor}.{patch}" + (f"-{pre}" if pre else "")
    if eco == "heron":
        return f"{major}.{minor}" + (f".{patch}" if patch else "") + (f"{pre}" if pre else "")
    # crane
    return f"{major}.{minor}" + (f"-{patch}" if patch else "")


def scenario_shared_slot_leverage():
    """Many low-crit heron/wren/crane deployments vs few high-crit plain deployments."""
    deps = [
        {"deployment_id": "d_plain_1", "team_id": "t0", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d_plain_2", "team_id": "t0", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ]
    for i in range(40):
        deps.append({
            "deployment_id": f"d_shared_{i:02d}",
            "team_id": f"t{(i % 4) + 1}",
            "criticality": 1,
            "windows": [0, 1, 2, 3, 4, 5, 6],
        })
    ev = {0: {"releases": [], "advisories": [], "scans": []}}
    ev[0]["releases"].extend([
        ("plain", "openssl", "1.0.0"),
        ("plain", "openssl", "1.1.0"),
        ("heron", "libz", "1.0"),
        ("heron", "libz", "2.0"),
        ("wren", "core", "1.0.0"),
        ("wren", "core", "2.0.0"),
    ])
    ev[0]["scans"].append(("d_plain_1", [{"ecosystem": "plain", "package": "openssl", "version": "1.0.0"}]))
    ev[0]["scans"].append(("d_plain_2", [{"ecosystem": "plain", "package": "openssl", "version": "1.0.0"}]))
    for i in range(40):
        ev[0]["scans"].append((f"d_shared_{i:02d}", [
            {"ecosystem": "heron", "package": "libz", "version": "1.0"},
            {"ecosystem": "wren", "package": "core", "version": "1.0.0"},
        ]))
    ev[0]["advisories"].extend([
        {"advisory_id": "A_PLAIN", "ecosystem": "plain", "package": "openssl",
         "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 80, "likelihood": 200},
        {"advisory_id": "A_HERON", "ecosystem": "heron", "package": "libz",
         "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 70, "likelihood": 200},
        {"advisory_id": "A_WREN", "ecosystem": "wren", "package": "core",
         "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 65, "likelihood": 200},
    ])
    return {
        "name": "shared_slot_leverage",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: 1 for d in range(1, 20)},
        "num_days": 20,
    }


def scenario_multi_version_and_regressions():
    """Tests choosing version that closes multiple advisories/deployments without hitting regression ranges."""
    deps = []
    for i in range(30):
        deps.append({
            "deployment_id": f"d{i:02d}",
            "team_id": f"t{i % 3}",
            "criticality": 5 if i < 5 else 2,
            "windows": [0, 1, 2, 3, 4, 5, 6],
        })
    ev = {0: {"releases": [], "advisories": [], "scans": []}}
    # heron pkg-a: 1.0, 2.0 (closes A1, opens A2!), 2.5 (closes both A1 & A2), 3.0 (opens A3!)
    for v in ("1.0", "1.5", "2.0", "2.5", "3.0"):
        ev[0]["releases"].append(("heron", "pkg-a", v))
    for v in ("1.0.0", "1.2.0", "1.5.0", "2.0.0"):
        ev[0]["releases"].append(("wren", "pkg-b", v))
    for v in ("1.0-1", "1.1-1", "1.2-1", "2.0-1"):
        ev[0]["releases"].append(("crane", "pkg-c", v))

    ev[0]["advisories"].extend([
        {"advisory_id": "A1", "ecosystem": "heron", "package": "pkg-a",
         "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 90, "likelihood": 400},
        {"advisory_id": "A2", "ecosystem": "heron", "package": "pkg-a",
         "ranges": [{"introduced": "1.5", "fixed": "2.5"}], "severity": 60, "likelihood": 300},
        {"advisory_id": "A3", "ecosystem": "heron", "package": "pkg-a",
         "ranges": [{"introduced": "3.0", "fixed": None}], "severity": 95, "likelihood": 800},
        {"advisory_id": "B1", "ecosystem": "wren", "package": "pkg-b",
         "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}], "severity": 75, "likelihood": 500},
        {"advisory_id": "B2", "ecosystem": "wren", "package": "pkg-b",
         "ranges": [{"introduced": "1.2.0", "fixed": "2.0.0"}], "severity": 85, "likelihood": 500},
        {"advisory_id": "C1", "ecosystem": "crane", "package": "pkg-c",
         "ranges": [{"introduced": "1.0-1", "fixed": "2.0-1"}], "severity": 50, "likelihood": 100},
    ])
    for i in range(30):
        v_a = "1.0" if i < 10 else "1.5"
        v_b = "1.0.0" if i % 2 == 0 else "1.2.0"
        ev[0]["scans"].append((f"d{i:02d}", [
            {"ecosystem": "heron", "package": "pkg-a", "version": v_a},
            {"ecosystem": "wren", "package": "pkg-b", "version": v_b},
            {"ecosystem": "crane", "package": "pkg-c", "version": "1.0-1"},
        ]))
    # Mid-quarter yank of 2.5? No, yank 3.0 is already bad; yank 2.0 on day 3
    ev[3] = {"yanks": [("heron", "pkg-a", "2.0")]}
    return {
        "name": "multi_version_regressions",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: 2 for d in range(1, 25)},
        "num_days": 25,
    }


def scenario_windows_and_deadlines():
    """Tests window gaps (weekly vs daily) and fix_by 5x overdue cliffs + freezes."""
    deps = []
    for i in range(30):
        # Half have weekly windows [0] or [3], half have daily windows
        win = [i % 7] if i < 15 else [0, 1, 2, 3, 4, 5, 6]
        deps.append({
            "deployment_id": f"d{i:02d}",
            "team_id": f"t{i % 5}",
            "criticality": 3,
            "windows": win,
        })
    ev = {0: {"releases": [], "advisories": [], "scans": [], "freezes": []}}
    for p in range(6):
        eco = ("plain", "wren", "heron", "crane")[p % 4]
        ev[0]["releases"].append((eco, f"p{p}", _ver(eco, 1)))
        ev[0]["releases"].append((eco, f"p{p}", _ver(eco, 2)))
        ev[0]["advisories"].append({
            "advisory_id": f"ADV{p}",
            "ecosystem": eco,
            "package": f"p{p}",
            "ranges": [{"introduced": _ver(eco, 1), "fixed": _ver(eco, 2)}],
            "severity": 92 if p < 2 else 75,
            "likelihood": 300,
        })
    for i in range(30):
        pkgs = [
            {"ecosystem": ("plain", "wren", "heron", "crane")[p % 4], "package": f"p{p}",
             "version": _ver(("plain", "wren", "heron", "crane")[p % 4], 1)}
            for p in range(6)
        ]
        ev[0]["scans"].append((f"d{i:02d}", pkgs))
    # Freeze some deployments days 5..12
    for i in range(0, 10, 2):
        ev[2] = ev.get(2, {})
        ev[2].setdefault("freezes", []).append((f"d{i:02d}", 5, 12))
    return {
        "name": "windows_and_deadlines",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {d: 4 for d in range(0, 45)},
        "num_days": 45,
    }


def scenario_yanks_equivalence_zero_sev():
    """Adversarial: yanks, equivalent version text, severity=0, negative-gain Rule 4 check."""
    deps = [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ]
    ev = {
        0: {
            "releases": [
                ("heron", "hz", "1.0"), ("heron", "hz", "2.0"), ("heron", "hz", "3.0"),
                ("wren", "wz", "1.0.0+build1"), ("wren", "wz", "2.0.0-rc.1"), ("wren", "wz", "2.0.0"),
                ("plain", "pz", "1.0.0"), ("plain", "pz", "2.0.0"),
            ],
            "advisories": [
                {"advisory_id": "Z1", "ecosystem": "plain", "package": "pz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 0, "likelihood": 0},
                {"advisory_id": "Z2", "ecosystem": "plain", "package": "pz",
                 "ranges": [{"introduced": "2.0.0", "fixed": None}], "severity": 10, "likelihood": 0},
                {"advisory_id": "H1", "ecosystem": "heron", "package": "hz",
                 "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 60, "likelihood": 100},
                {"advisory_id": "W1", "ecosystem": "wren", "package": "wz",
                 "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0-rc.1"}], "severity": 50, "likelihood": 500},
            ],
            "scans": [
                ("d1", [{"ecosystem": "heron", "package": "hz", "version": "1.0.0"},
                        {"ecosystem": "wren", "package": "wz", "version": "1.0.0+other"}]),
                ("d2", [{"ecosystem": "heron", "package": "hz", "version": "1.0"}]),
                ("d3", [{"ecosystem": "plain", "package": "pz", "version": "1.0.0"}]),
            ],
            "yanks": [("heron", "hz", "2.0.0")],
        }
    }
    return {
        "name": "adversarial_yank_equiv_zero_sev",
        "deployments": deps,
        "events_by_day": ev,
        "plan_slots": {1: 10, 2: 10},
        "num_days": 5,
    }


def generate_random_quarter(seed, num_deps=80, num_pkgs=30, num_days=90, slots_per_day=5):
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

    pkg_defs = []
    for p in range(num_pkgs):
        # Realistic ecosystem mix
        eco = ecosystems[p % 4]
        pkg_defs.append((eco, f"pkg-{p:02d}"))

    ev = {}
    def add_ev(day, kind, item):
        ev.setdefault(day, {}).setdefault(kind, []).append(item)

    # Initial releases on day 0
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
        for v in vers[:5]:
            add_ev(0, "releases", (eco, pkg, v))

    # Later releases
    for eco, pkg in pkg_defs:
        for v in pkg_vers[(eco, pkg)][5:]:
            add_ev(rng.randint(5, max(6, num_days // 2)), "releases", (eco, pkg, v))

    # Initial scans on day 0
    for dep in deps:
        chosen_pkgs = rng.sample(pkg_defs, rng.randint(8, min(18, num_pkgs)))
        pkgs = []
        for eco, pkg in chosen_pkgs:
            v = rng.choice(pkg_vers[(eco, pkg)][:3])
            pkgs.append({"ecosystem": eco, "package": pkg, "version": v})
        add_ev(0, "scans", (dep["deployment_id"], pkgs))

    # Advisories throughout the quarter
    num_advs = num_pkgs * 4
    adv_ids = []
    for a in range(num_advs):
        eco, pkg = rng.choice(pkg_defs)
        vers = pkg_vers[(eco, pkg)]
        i_idx = rng.randint(0, 2)
        f_idx = rng.randint(i_idx + 1, len(vers) - 1) if rng.random() < 0.88 else None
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

    # Exploited waves correlated with likelihood
    for aid, pub_day, lik in adv_ids:
        if rng.random() < (lik / 2500.0) and pub_day + 2 < num_days:
            add_ev(rng.randint(pub_day + 1, num_days - 1), "exploited", aid)

    # Occasional yanks and freezes
    for _ in range(max(2, num_pkgs // 5)):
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
    """Max data volume from A 2: 300 deps, 100 pkgs (30/dep), 3000 releases, 600 advisories -> 180k exposures."""
    deps = [
        {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}",
         "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
        for i in range(300)
    ]
    ecos = ("plain", "wren", "heron", "crane")
    ev = {0: {"releases": [], "scans": [], "advisories": []}}
    # 100 packages, 30 releases each = 3,000 releases
    for p in range(100):
        eco = ecos[p % 4]
        for v in range(1, 31):
            ver = f"{v}.0.0" if eco in ("plain", "wren") else (f"{v}.0" if eco == "heron" else f"{v}.0-1")
            ev[0]["releases"].append((eco, f"pkg{p:02d}", ver))
    # 30 packages per deployment (first 30 packages shared across all 300 deployments -> 180k exposures)
    pkgs = [
        {"ecosystem": ecos[p % 4], "package": f"pkg{p:02d}",
         "version": "1.0.0" if ecos[p % 4] in ("plain", "wren") else ("1.0" if ecos[p % 4] == "heron" else "1.0-1")}
        for p in range(30)
    ]
    for i in range(300):
        ev[0]["scans"].append((f"d{i:03d}", pkgs))
    # 600 advisories across those 30 packages (20 per package)
    for a in range(600):
        p = a % 30
        eco = ecos[p % 4]
        intro = "1.0.0" if eco in ("plain", "wren") else ("1.0" if eco == "heron" else "1.0-1")
        fixed_n = 5 + (a % 10)
        fixed = f"{fixed_n}.0.0" if eco in ("plain", "wren") else (f"{fixed_n}.0" if eco == "heron" else f"{fixed_n}.0-1")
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
        scenario_shared_slot_leverage(),
        scenario_multi_version_and_regressions(),
        scenario_windows_and_deadlines(),
        scenario_yanks_equivalence_zero_sev(),
        generate_random_quarter(101, num_deps=60, num_pkgs=24, num_days=60, slots_per_day=3),
        generate_random_quarter(202, num_deps=80, num_pkgs=32, num_days=90, slots_per_day=5),
        generate_random_quarter(303, num_deps=120, num_pkgs=40, num_days=90, slots_per_day=8),
        generate_random_quarter(404, num_deps=150, num_pkgs=50, num_days=120, slots_per_day=10),
        generate_random_quarter(505, num_deps=100, num_pkgs=30, num_days=180, slots_per_day=4),
        generate_dense_max_scale_snapshot(),
    ]
