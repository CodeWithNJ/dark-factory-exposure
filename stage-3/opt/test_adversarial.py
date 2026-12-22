"""Adversarial & edge-case Rule 3/4 compliance and quality tests for Stage 3 policy."""
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from policy import plan as opt_plan
from scenarios import generate_random_quarter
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


def case_preexisting_broken_unrelated():
    # a 1.0 requires b >= 2.0, but scan has b 1.0 (pre-existing broken!).
    # Upgrading c 1.0 -> 2.0 must STILL be allowed and required by Rule 4!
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


def case_cycle_and_reverse_co_upgrade():
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("heron", "x", "1.0", [{"package": "y", "range": {"introduced": "1.0", "fixed": "2.0"}}])
    f.add_release("heron", "x", "2.0", [{"package": "y", "range": {"introduced": "2.0", "fixed": None}}])
    f.add_release("heron", "y", "1.0", [{"package": "x", "range": {"introduced": "1.0", "fixed": "2.0"}}])
    f.add_release("heron", "y", "2.0", [{"package": "x", "range": {"introduced": "2.0", "fixed": None}}])
    f.scan("d1", [{"ecosystem": "heron", "package": "x", "version": "1.0"}, {"ecosystem": "heron", "package": "y", "version": "1.0"}], 0)
    f.add_advisory({"advisory_id": "AX", "ecosystem": "heron", "package": "x", "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 90, "likelihood": 200}, 0)
    exps = f.exposures(1)
    # 1 slot: cannot upgrade cycle (needs 2 slots)
    u1 = opt_plan(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert u1 == [], u1
    validate_plan_rules(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u1, version_key, f.release_requires)
    # 2 slots: must co-upgrade both x and y to 2.0
    u2 = opt_plan(1, 2, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert {(m["package"], m["version"]) for m in u2} == {("x", "2.0"), ("y", "2.0")}, u2
    validate_plan_rules(1, 2, f.deployments, f.releases, f.advisories, exps, set(), set(), u2, version_key, f.release_requires)


def case_yanked_dep_and_new_adv_avoidance():
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("wren", "app", "1.0.0", [{"package": "core", "range": {"introduced": None, "fixed": "2.0.0"}}])
    f.add_release("wren", "app", "2.0.0", [{"package": "core", "range": {"introduced": "2.0.0", "fixed": None}}])
    f.add_release("wren", "core", "1.0.0", [])
    f.add_release("wren", "core", "2.0.0", [])  # yanked!
    f.add_release("wren", "core", "2.1.0", [])  # affected by new critical adv!
    f.add_release("wren", "core", "2.2.0", [])  # clean!
    f.scan("d1", [{"ecosystem": "wren", "package": "app", "version": "1.0.0"}, {"ecosystem": "wren", "package": "core", "version": "1.0.0"}], 0)
    f.yank("wren", "core", "2.0.0")
    f.add_advisory({"advisory_id": "A_APP", "ecosystem": "wren", "package": "app", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 70, "likelihood": 100}, 0)
    f.add_advisory({"advisory_id": "A_CORE_NEW", "ecosystem": "wren", "package": "core", "ranges": [{"introduced": "2.1.0", "fixed": "2.2.0"}], "severity": 95, "likelihood": 900}, 0)
    exps = f.exposures(1)
    u = opt_plan(1, 2, f.deployments, f.releases, f.advisories, exps, f.yanked, set(), version_key, f.release_requires)
    assert {(m["package"], m["version"]) for m in u} == {("app", "2.0.0"), ("core", "2.2.0")}, u
    validate_plan_rules(1, 2, f.deployments, f.releases, f.advisories, exps, f.yanked, set(), u, version_key, f.release_requires)


def case_missing_req_pkg_fallback():
    # app 2.0 requires missing pkg `ghost` -> blocked; app 3.0 has no req -> chosen!
    f = SimFleet([{"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]}])
    f.add_release("crane", "app", "1.0-1", [])
    f.add_release("crane", "app", "2.0-1", [{"package": "ghost", "range": {"introduced": None, "fixed": None}}])
    f.add_release("crane", "app", "3.0-1", [])
    f.scan("d1", [{"ecosystem": "crane", "package": "app", "version": "1.0-1"}], 0)
    f.add_advisory({"advisory_id": "AC1", "ecosystem": "crane", "package": "app", "ranges": [{"introduced": None, "fixed": "2.0-1"}], "severity": 60, "likelihood": 100}, 0)
    exps = f.exposures(1)
    u = opt_plan(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), version_key, f.release_requires)
    assert len(u) == 1 and u[0]["version"] == "3.0-1", u
    validate_plan_rules(1, 1, f.deployments, f.releases, f.advisories, exps, set(), set(), u, version_key, f.release_requires)


def case_fuzz_dense_dependencies():
    for seed in (11, 22, 33, 44, 55, 66, 77, 88):
        sc = generate_random_quarter(seed, num_deps=50, num_pkgs=24, num_days=40, slots_per_day=(seed % 4) + 1, dep_density=0.75)
        res = simulate_quarter(sc, opt_plan, check_rules=True)
        assert res["max_ms"] < 250.0, f"seed {seed} slow: {res['max_ms']}"


def main():
    check_case("empty_and_zero_slots", case_empty_and_zero_slots)
    check_case("preexisting_broken_unrelated", case_preexisting_broken_unrelated)
    check_case("cycle_and_reverse_co_upgrade", case_cycle_and_reverse_co_upgrade)
    check_case("yanked_dep_and_new_adv_avoidance", case_yanked_dep_and_new_adv_avoidance)
    check_case("missing_req_pkg_fallback", case_missing_req_pkg_fallback)
    check_case("fuzz_dense_dependencies_8seeds", case_fuzz_dense_dependencies)
    print("ALL ADVERSARIAL TESTS PASSED!")


if __name__ == "__main__":
    main()
