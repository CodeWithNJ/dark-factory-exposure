"""Benchmark Stage 3 reference policy and verify rule validator & via semantics."""
import os
import sys

from sim import SimFleet, compute_via_map, reference_plan, simulate_quarter, validate_plan_rules, version_key
from scenarios import all_scenarios


def run_unit_checks():
    # 1. Check via computation with chain + cycle + diamond + standalone
    fleet = SimFleet([
        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ])
    fleet.add_release("wren", "api", "1.0.0", [{"package": "mid", "range": {"introduced": None, "fixed": None}}])
    fleet.add_release("wren", "worker", "1.0.0", [{"package": "mid", "range": {"introduced": None, "fixed": None}}])
    fleet.add_release("wren", "mid", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": None}}])
    fleet.add_release("wren", "libz", "1.0.0", [])
    fleet.add_release("wren", "cyc1", "1.0.0", [{"package": "cyc2", "range": {"introduced": None, "fixed": None}}])
    fleet.add_release("wren", "cyc2", "1.0.0", [{"package": "cyc1", "range": {"introduced": None, "fixed": None}}])
    fleet.scan("d1", [
        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "mid", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "cyc1", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "cyc2", "version": "1.0.0"},
    ], 0)
    via_map = compute_via_map(fleet.deployments["d1"]["packages"], fleet.release_requires, version_key)
    assert via_map[("wren", "api")] == ["api"]
    assert via_map[("wren", "libz")] == ["api", "worker"]
    assert via_map[("wren", "cyc1")] == []
    assert via_map[("wren", "cyc2")] == []

    # 2. Check spec example: 3 slots upgrades all 3, 2 slots upgrades 0
    fleet2 = SimFleet([
        {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ])
    fleet2.add_release("wren", "libz", "1.0.0", [])
    fleet2.add_release("wren", "libz", "1.1.0", [])
    fleet2.add_release("wren", "libz", "2.0.0", [])
    fleet2.add_release("wren", "api", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
    fleet2.add_release("wren", "api", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}])
    fleet2.add_release("wren", "worker", "1.0.0", [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}])
    fleet2.add_release("wren", "worker", "2.0.0", [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}])
    fleet2.scan("d1", [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
    ], 0)
    fleet2.add_advisory({
        "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 80, "likelihood": 100
    }, 0)
    exps = fleet2.exposures(0)
    assert exps[0]["via"] == ["api", "worker"]

    u2 = reference_plan(0, 2, fleet2.deployments, fleet2.releases, fleet2.advisories,
                        exps, set(), set(), version_key, fleet2.release_requires)
    assert u2 == [], f"expected [] for 2 slots, got {u2}"
    validate_plan_rules(0, 2, fleet2.deployments, fleet2.releases, fleet2.advisories,
                        exps, set(), set(), u2, version_key, fleet2.release_requires)

    u3 = reference_plan(0, 3, fleet2.deployments, fleet2.releases, fleet2.advisories,
                        exps, set(), set(), version_key, fleet2.release_requires)
    assert {(x["package"], x["version"]) for x in u3} == {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}, u3
    validate_plan_rules(0, 3, fleet2.deployments, fleet2.releases, fleet2.advisories,
                        exps, set(), set(), u3, version_key, fleet2.release_requires)
    print("Unit checks passed!")


def main():
    run_unit_checks()
    header = f"{'Scenario':<34} | {'Loss':>12} | {'Upgrades':>8} | {'Slots':>7} | {'Max ms':>8} | {'P95 ms':>8}"
    print(header)
    print("-" * len(header))
    for sc in all_scenarios():
        res = simulate_quarter(sc, reference_plan, check_rules=True)
        print(f"{sc['name']:<34} | {res['loss']:>12,d} | {res['upgrades']:>8d} | {res['slots_used']:>7d} | {res['max_ms']:>8.1f} | {res['p95_ms']:>8.1f}")


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    main()
