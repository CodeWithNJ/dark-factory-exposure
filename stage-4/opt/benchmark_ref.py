"""Benchmark Stage 4 reference policy and verify Stage 4 simulator semantics & Rule 3/4."""
import os
import sys

from scenarios import all_scenarios
from sim import SimFleet, compute_via_map, reference_plan, simulate_quarter, validate_plan_rules, version_key


def run_unit_checks():
    # 1. Stage 4 timeline: amendment moving fix_by, withdrawal closing, exploited since, late scan, known + as_of
    f = SimFleet([
        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ])
    f.add_release("wren", "libz", "1.0.0", [], day=0)
    f.add_release("wren", "libz", "1.2.0", [], day=0)
    f.add_release("wren", "libz", "1.5.0", [], day=0)
    f.add_advisory({
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 30, "likelihood": 100,
    }, day=2)
    f.scan("d1", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], day=4)
    # Day 10: amend severity 30 -> 95 (fix_by moves from 4+180=184 to 4+7=11!) and widen fixed to 1.5.0
    f.amend_advisory("A1", day=10, ranges=[{"introduced": "1.0.0", "fixed": "1.5.0"}], severity=95)
    # Day 15: exploited since day 11
    f.mark_exploited("A1", day=15, since=11)
    # Day 16: advance service day to 16, then send late scan for day 12 reporting libz 1.2.0
    f.add_release("wren", "libz", "1.6.0", [], day=16)
    f.scan("d1", [{"ecosystem": "wren", "package": "libz", "version": "1.2.0"}], day=12)

    # Known at day 10 (before day 15 exploited and before day 16 late scan):
    ex_10_k10 = f.exposures(as_of=10, known=10)
    assert len(ex_10_k10) == 1
    assert ex_10_k10[0]["version"] == "1.0.0"
    assert ex_10_k10[0]["fix_by"] == 4 + 7  # amended severity on day 10
    assert ex_10_k10[0]["exploited"] is False

    # Known at day 15 (exploited since 11 known, late scan at day 16 NOT yet known!):
    ex_12_k15 = f.exposures(as_of=12, known=15)
    assert ex_12_k15[0]["version"] == "1.0.0"
    assert ex_12_k15[0]["exploited"] is True
    assert ex_12_k15[0]["overdue"] is True

    # Current knowledge (known=None or known=16) at as_of=12 sees the late scan!
    ex_12_now = f.exposures(as_of=12, known=16)
    assert ex_12_now[0]["version"] == "1.2.0"
    assert f.deployments["d1"]["last_scan_day"] == 12

    # 2. Accepted risk: excluded from Rule 4, weight=0, overdue=False, left off reference_plan
    f.add_acceptance("d1", "A1", from_day=16, until_day=20)
    ex_16 = f.exposures(16)
    assert ex_16[0]["accepted_until"] == 20
    assert ex_16[0]["overdue"] is False
    assert f.day_loss(16) == 0

    u_ref = reference_plan(16, 1, f.deployments, f.releases, f.advisories,
                           ex_16, set(), set(), version_key, f.release_requires)
    assert u_ref == [], f"expected reference_plan to omit accepted exposure, got {u_ref}"
    validate_plan_rules(16, 1, f.deployments, f.releases, f.advisories,
                        ex_16, set(), set(), u_ref, version_key, f.release_requires)

    # Withdrawal closes exposure
    f.withdraw_advisory("A1", day=17)
    assert f.exposures(17) == []
    print("Stage 4 unit checks passed!")


def main():
    run_unit_checks()
    header = f"{'Scenario':<32} | {'Loss':>12} | {'Upgrades':>8} | {'Slots':>7} | {'Max ms':>8} | {'P95 ms':>8}"
    print(header)
    print("-" * len(header))
    for sc in all_scenarios():
        if "dense" in sc["name"] and "--dense" not in sys.argv:
            print(f"{sc['name']:<32} | {'SKIPPED(--dense)':>12} | {'-':>8} | {'-':>7} | {'-':>8} | {'-':>8}")
            continue
        res = simulate_quarter(sc, reference_plan, check_rules=True)
        print(f"{sc['name']:<32} | {res['loss']:>12,d} | {res['upgrades']:>8d} | {res['slots_used']:>7d} | {res['max_ms']:>8.1f} | {res['p95_ms']:>8.1f}")


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    main()
