"""Benchmark Stage 2 reference, baseline, and promoted candidate policy with strict gates."""
import importlib.util
import os
import sys

from sim import reference_plan, simulate_quarter, validate_plan_rules, version_key
from scenarios import all_scenarios, generate_random_quarter


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_adversarial_edge_checks(plan_fn):
    # 1. slots=0, empty exposures, frozen, out-of-window, yanked-only
    deps = {
        "d1": {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0],
               "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
        "d2": {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1],
               "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]},
    }
    rels = {("heron", "libz"): ["1.0", "2.0"]}
    advs = {"A1": {"advisory_id": "A1", "ecosystem": "heron", "package": "libz",
                   "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80,
                   "likelihood": 100, "published_day": 0, "exploited_day": None}}
    exps = [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
             "version": "1.0", "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False},
            {"deployment_id": "d2", "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
             "version": "1.0", "opened_day": 0, "fix_by": 30, "exploited": False, "overdue": False}]
    assert plan_fn(0, 0, deps, rels, advs, exps, set(), set(), version_key) == []
    assert plan_fn(0, 5, deps, rels, advs, [], set(), set(), version_key) == []
    assert plan_fn(0, 5, deps, rels, advs, exps, {("heron", "libz", "2.0")}, set(), version_key) == []
    assert plan_fn(0, 5, deps, rels, advs, exps, set(), {"d1"}, version_key) == []
    ups = plan_fn(0, 5, deps, rels, advs, exps, set(), set(), version_key)
    validate_plan_rules(0, 5, deps, rels, advs, exps, set(), set(), ups, version_key)
    assert ups == [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"}]


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    repo_stage2 = os.path.abspath(os.path.join(here, ".."))
    builder_planner_path = os.path.join(repo_stage2, "planner.py")
    policies = [("reference", reference_plan)]
    if os.path.exists(builder_planner_path):
        builder_mod = _load_module("builder_planner", builder_planner_path)
        policies.append(("builder_cur", builder_mod.plan))
    cand_mod = _load_module("cand_policy", os.path.join(here, "policy.py"))
    policies.append(("candidate", cand_mod.plan))

    run_adversarial_edge_checks(cand_mod.plan)

    scenarios = all_scenarios()
    header = f"{'Scenario':<34} | {'Policy':<12} | {'Loss':>12} | {'vs Ref':>8} | {'Max ms':>8} | {'P95 ms':>8}"
    print(header)
    print("-" * len(header))
    cand_pcts = []
    cand_max_ms = 0.0
    for sc in scenarios:
        ref_loss = None
        for pname, pfn in policies:
            res = simulate_quarter(sc, pfn, check_rules=True)
            if ref_loss is None:
                ref_loss = res["loss"]
                delta_str = "   base"
            else:
                pct = ((ref_loss - res["loss"]) / ref_loss * 100.0) if ref_loss > 0 else 0.0
                delta_str = f"{pct:+6.2f}%"
                if pname == "candidate":
                    cand_pcts.append((sc["name"], pct))
                    cand_max_ms = max(cand_max_ms, res["max_ms"])
                    assert res["loss"] <= ref_loss, f"{sc['name']} regressed vs reference: {res['loss']} > {ref_loss}"
                    assert res["max_ms"] < 600.0, f"{sc['name']} exceeded 600ms budget: {res['max_ms']:.1f}ms"
            print(f"{sc['name']:<34} | {pname:<12} | {res['loss']:>12,d} | {delta_str:>8} | {res['max_ms']:>8.1f} | {res['p95_ms']:>8.1f}")
        print("-" * len(header))

    # Additional 10-seed randomized stress validation
    extra_pcts = []
    for seed in range(2000, 2010):
        sc = generate_random_quarter(seed, num_deps=75, num_pkgs=28, num_days=75, slots_per_day=4)
        ref_res = simulate_quarter(sc, reference_plan, check_rules=True)
        cand_res = simulate_quarter(sc, cand_mod.plan, check_rules=True)
        assert cand_res["loss"] <= ref_res["loss"], f"seed {seed} regressed: {cand_res['loss']} > {ref_res['loss']}"
        assert cand_res["max_ms"] < 600.0
        extra_pcts.append((ref_res["loss"] - cand_res["loss"]) / ref_res["loss"] * 100.0)

    mean_suite = sum(p for _, p in cand_pcts) / len(cand_pcts)
    mean_stress = sum(extra_pcts) / len(extra_pcts)
    print(f"Summary: 0 rule violations across 20 scenarios | max_ms={cand_max_ms:.1f}ms (<600ms) | "
          f"mean_suite={mean_suite:+.2f}% | mean_10seed_stress={mean_stress:+.2f}% (min={min(extra_pcts):+.2f}%)")
    assert mean_suite > 5.0 and mean_stress > 5.0


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    main()
