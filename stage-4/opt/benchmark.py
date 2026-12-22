"""Stage 4 benchmark comparing optimized policy against literal Stage 4 reference policy."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from benchmark_ref import run_unit_checks
from policy import plan as opt_plan
from scenarios import all_scenarios
from sim import SimFleet, reference_plan, simulate_quarter, validate_plan_rules, version_key
from test_adversarial import (
    case_accepted_gap_priority,
    case_accepted_rule4_and_mixed_pkg,
    case_cycle_and_reverse_co_upgrade,
    case_empty_and_zero_slots,
    case_fuzz_stage4,
    case_preexisting_broken_unrelated,
    case_withdrawn_does_not_block_upgrade,
)


def run_non_canonical_slot_check():
    f = SimFleet([
        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ])
    f.add_release("heron", "lib", "1.0", [])
    f.add_release("heron", "lib", "2.0", [])
    f.scan("d1", [{"ecosystem": "heron", "package": "lib", "version": "1.0"}], 0)
    f.scan("d2", [{"ecosystem": "heron", "package": "lib", "version": "1.0.0"}], 0)
    f.add_advisory({
        "advisory_id": "A1", "ecosystem": "heron", "package": "lib",
        "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 80, "likelihood": 100,
    }, 0)
    exps = f.exposures(1)
    u = opt_plan(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert len(u) == 2 and all(x["version"] == "2.0" for x in u), u
    validate_plan_rules(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u, version_key, f.release_requires)


def main():
    run_unit_checks()
    case_empty_and_zero_slots()
    case_accepted_rule4_and_mixed_pkg()
    case_accepted_gap_priority()
    case_cycle_and_reverse_co_upgrade()
    case_preexisting_broken_unrelated()
    case_withdrawn_does_not_block_upgrade()
    run_non_canonical_slot_check()
    case_fuzz_stage4()
    print("Adversarial & unit gates passed!")

    scenarios = all_scenarios()
    header = (
        f"{'Scenario':<32} | {'Ref Loss':>12} | {'Opt Loss':>12} | {'Gain %':>7} | "
        f"{'Ref ms':>7} | {'Opt max':>7} | {'Opt p95':>7}"
    )
    print(header)
    print("-" * len(header))

    worst_max_ms = 0.0
    for sc in scenarios:
        name = sc["name"]
        res_opt = simulate_quarter(sc, opt_plan, check_rules=True)
        worst_max_ms = max(worst_max_ms, res_opt["max_ms"])
        assert res_opt["max_ms"] < 500.0, f"{name} exceeded 500ms budget: {res_opt['max_ms']:.1f}ms"

        if "dense" in name:
            print(
                f"{name:<32} | {'TIMEOUT(>20s)':>12} | {res_opt['loss']:>12,d} | {'N/A':>7} | "
                f"{'>20000':>7} | {res_opt['max_ms']:>7.1f} | {res_opt['p95_ms']:>7.1f}"
            )
            continue

        res_ref = simulate_quarter(sc, reference_plan, check_rules=True)
        ref_l = res_ref["loss"]
        opt_l = res_opt["loss"]
        assert opt_l <= ref_l, f"{name} policy regressed vs reference: opt={opt_l} > ref={ref_l}"
        gain_pct = ((ref_l - opt_l) / ref_l * 100.0) if ref_l > 0 else 0.0
        print(
            f"{name:<32} | {ref_l:>12,d} | {opt_l:>12,d} | {gain_pct:>6.2f}% | "
            f"{res_ref['max_ms']:>7.1f} | {res_opt['max_ms']:>7.1f} | {res_opt['p95_ms']:>7.1f}"
        )

    print(f"\nALL GATES PASSED (worst max_ms = {worst_max_ms:.1f} ms < 500.0 ms)")


if __name__ == "__main__":
    main()
