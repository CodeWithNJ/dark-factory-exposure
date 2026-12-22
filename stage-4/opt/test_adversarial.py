"""Adversarial & edge-case Rule 3/4 compliance and quality tests for Stage 4 policy."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from policy import plan as opt_plan
from scenarios import generate_stage4_random_quarter
from sim import SimFleet, simulate_quarter, validate_plan_rules, version_key


def check_case(name, fn):
    fn()
    print(f"PASS {name}")


def case_empty_and_zero_slots():
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("wren", "lib", "1.0.0", [])
    f.add_release("wren", "lib", "2.0.0", [])
    f.scan("d1", [{"ecosystem": "wren", "package": "lib", "version": "1.0.0"}], 0)
    f.add_advisory({"advisory_id": "A1", "ecosystem": "wren", "package": "lib", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 500}, 0)
    exps = f.exposures(1)
    assert opt_plan(1, 0, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires) == []
    assert opt_plan(1, 5, f.deployments, f.releases, f.advisories, [], set(), set(), version_key, f.release_requires) == []
    assert opt_plan(1, 5, f.deployments, f.releases, f.advisories, exps, set(), {"d1"}, version_key, f.release_requires) == []


def case_accepted_rule4_and_mixed_pkg():
    # d1 runs libz 1.0.0 with A1 (accepted until day 100) and A2 (unaccepted).
    # 1.1.0 closes A2 (keeps A1); 1.2.0 closes both; 1.2.0 introduces A3 (severity 95).
    # Policy should choose 1.1.0 (not 1.2.0!) because A1 is accepted until day 100!
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("wren", "libz", "1.0.0", [])
    f.add_release("wren", "libz", "1.1.0", [])
    f.add_release("wren", "libz", "1.2.0", [])
    f.scan("d1", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 0)
    f.add_advisory({"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 90, "likelihood": 500}, 0)
    f.add_advisory({"advisory_id": "A2", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 70, "likelihood": 500}, 0)
    f.add_advisory({"advisory_id": "A3", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": "1.2.0", "fixed": None}], "severity": 95, "likelihood": 900}, 0)
    f.add_acceptance("d1", "A1", from_day=0, until_day=100)
    exps = f.exposures(1)
    u = opt_plan(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert len(u) == 1 and u[0]["version"] == "1.1.0", u
    validate_plan_rules(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u, version_key, f.release_requires)


def case_accepted_gap_priority():
    # d_gap (windows=[0], crit=5) accepted until day 8 -> expires on day 9 before day 14 window!
    # d_daily (windows=[0..6], crit=1) unaccepted, severity=40.
    # On day 7 with 1 slot, upgrading d_gap saves far more than d_daily, and uses 1/1 slot (Rule 4 ok!).
    f = SimFleet([
        {"deployment_id": "d_gap", "team_id": "t1", "criticality": 5, "windows": [0]},
        {"deployment_id": "d_daily", "team_id": "t1", "criticality": 1, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ])
    f.add_release("plain", "a", "1.0.0", [])
    f.add_release("plain", "a", "2.0.0", [])
    f.add_release("plain", "b", "1.0.0", [])
    f.add_release("plain", "b", "2.0.0", [])
    f.scan("d_gap", [{"ecosystem": "plain", "package": "a", "version": "1.0.0"}], 0)
    f.scan("d_daily", [{"ecosystem": "plain", "package": "b", "version": "1.0.0"}], 0)
    f.add_advisory({"advisory_id": "AA", "ecosystem": "plain", "package": "a", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 95, "likelihood": 500}, 0)
    f.add_advisory({"advisory_id": "AB", "ecosystem": "plain", "package": "b", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 40, "likelihood": 100}, 0)
    f.add_acceptance("d_gap", "AA", from_day=0, until_day=8)
    exps = f.exposures(7)
    u = opt_plan(7, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert len(u) == 1 and u[0]["deployment_id"] == "d_gap", u
    validate_plan_rules(7, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u, version_key, f.release_requires)


def case_cycle_and_reverse_co_upgrade():
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("heron", "x", "1.0", [{"package": "y", "range": {"introduced": "1.0", "fixed": "2.0"}}])
    f.add_release("heron", "x", "2.0", [{"package": "y", "range": {"introduced": "2.0", "fixed": None}}])
    f.add_release("heron", "y", "1.0", [{"package": "x", "range": {"introduced": "1.0", "fixed": "2.0"}}])
    f.add_release("heron", "y", "2.0", [{"package": "x", "range": {"introduced": "2.0", "fixed": None}}])
    f.scan("d1", [{"ecosystem": "heron", "package": "x", "version": "1.0"}, {"ecosystem": "heron", "package": "y", "version": "1.0"}], 0)
    f.add_advisory({"advisory_id": "AX", "ecosystem": "heron", "package": "x", "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 90, "likelihood": 200}, 0)
    exps = f.exposures(1)
    u1 = opt_plan(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert u1 == [], u1
    validate_plan_rules(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u1, version_key, f.release_requires)
    u2 = opt_plan(1, 2, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert {(m["package"], m["version"]) for m in u2} == {("x", "2.0"), ("y", "2.0")}, u2
    validate_plan_rules(1, 2, f.deployments, f.releases, f.advisories, exps, set(), set(), u2, version_key, f.release_requires)


def case_preexisting_broken_unrelated():
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("wren", "b", "1.0.0", [])
    f.add_release("wren", "b", "2.0.0", [])
    f.add_release("wren", "a", "1.0.0", [{"package": "b", "range": {"introduced": "2.0.0", "fixed": None}}])
    f.add_release("wren", "c", "1.0.0", [])
    f.add_release("wren", "c", "2.0.0", [])
    f.scan("d1", [
        {"ecosystem": "wren", "package": "a", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "b", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "c", "version": "1.0.0"},
    ], 0)
    f.add_advisory({"advisory_id": "AC", "ecosystem": "wren", "package": "c", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 80, "likelihood": 100}, 0)
    exps = f.exposures(1)
    u = opt_plan(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert len(u) == 1 and u[0]["package"] == "c" and u[0]["version"] == "2.0.0", u
    validate_plan_rules(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u, version_key, f.release_requires)


def case_withdrawn_does_not_block_upgrade():
    # A_WD was withdrawn on day 2, yet its ranges cover 2.0.0 with severity 99.
    # A_REAL covers 1.0.0..2.0.0 (severity 60). Upgrading to 2.0.0 must happen!
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("wren", "libz", "1.0.0", [], day=0)
    f.add_release("wren", "libz", "2.0.0", [], day=0)
    f.scan("d1", [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], 0)
    f.add_advisory({
        "advisory_id": "A_REAL", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}], "severity": 60, "likelihood": 200,
    }, 0)
    f.add_advisory({
        "advisory_id": "A_WD", "ecosystem": "wren", "package": "libz",
        "ranges": [{"introduced": "2.0.0", "fixed": None}], "severity": 99, "likelihood": 900,
    }, 0)
    f.withdraw_advisory("A_WD", 2)
    exps = f.exposures(3)
    u = opt_plan(3, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert len(u) == 1 and u[0]["version"] == "2.0.0", u
    validate_plan_rules(3, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u, version_key, f.release_requires)


def case_fuzz_stage4():
    for seed in (11, 22, 33, 44, 55, 66, 77, 88):
        sc = generate_stage4_random_quarter(seed, num_deps=50, num_pkgs=24, num_days=40, slots_per_day=(seed % 4) + 1, dep_density=0.75)
        res = simulate_quarter(sc, opt_plan, check_rules=True)
        assert res["max_ms"] < 350.0, f"seed {seed} slow: {res['max_ms']}"


def main():
    check_case("empty_and_zero_slots", case_empty_and_zero_slots)
    check_case("accepted_rule4_and_mixed_pkg", case_accepted_rule4_and_mixed_pkg)
    check_case("accepted_gap_priority", case_accepted_gap_priority)
    check_case("cycle_and_reverse_co_upgrade", case_cycle_and_reverse_co_upgrade)
    check_case("preexisting_broken_unrelated", case_preexisting_broken_unrelated)
    check_case("withdrawn_does_not_block_upgrade", case_withdrawn_does_not_block_upgrade)
    check_case("fuzz_stage4_8seeds", case_fuzz_stage4)
    print("ALL STAGE 4 ADVERSARIAL TESTS PASSED!")


if __name__ == "__main__":
    main()
