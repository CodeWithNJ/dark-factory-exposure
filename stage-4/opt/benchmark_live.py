"""Live-service Stage 4 HTTP benchmark & Rule 3/4/acceptance verification."""
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scenarios import scenario_accepted_expiry_gap, scenario_amendments_withdrawals_and_failures
from sim import SimFleet, reference_plan, simulate_quarter, validate_plan_rules, version_key


def _req(base_url, method, path, body=None, token=None, idem_key=None, timeout=10.0):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if idem_key is not None:
        headers["Idempotency-Key"] = idem_key
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    r = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, json.loads(raw.decode("utf-8")) if raw else None


def _idem():
    return f"opt4-{uuid.uuid4().hex}"


def run_live_scenario(base_url, sc):
    feed = "tok-feed"
    scanner = "tok-scan"
    ops = "tok-ops"
    teams = sorted({d["team_id"] for d in sc["deployments"]})
    team_toks = {t: f"tok-{t}" for t in teams}
    st, res = _req(base_url, "POST", "/_test/reset", {
        "teams": [{"team_id": t, "token": team_toks[t]} for t in teams],
        "deployments": sc["deployments"],
        "feed_token": feed,
        "scanner_token": scanner,
        "ops_token": ops,
    })
    assert st == 204, (st, res)

    sim = SimFleet(sc["deployments"])
    ev_by_day = sc["events_by_day"]
    plan_slots = sc["plan_slots"]
    num_days = sc["num_days"]
    total_loss = 0
    plan_ms = []
    summary_ms = []

    for day in range(num_days):
        ev = ev_by_day.get(day, {})
        for eco, pkg, ver, reqs in ev.get("releases", ()):
            body = {"ecosystem": eco, "package": pkg, "version": ver, "day": day}
            if reqs:
                body["requires"] = reqs
            st, res = _req(base_url, "POST", "/releases", body, token=feed, idem_key=_idem())
            assert st == 201, (day, st, res)
            sim.add_release(eco, pkg, ver, reqs, day=day)

        for adv in ev.get("advisories", ()):
            body = dict(adv, day=day)
            st, res = _req(base_url, "POST", "/advisories", body, token=feed, idem_key=_idem())
            assert st == 201, (day, st, res)
            sim.add_advisory(adv, day=day)

        for aid, ranges, sev in ev.get("amendments", ()):
            body = {"day": day}
            if ranges is not None:
                body["ranges"] = ranges
            if sev is not None:
                body["severity"] = sev
            st, res = _req(base_url, "POST", f"/advisories/{aid}/amendments", body, token=feed, idem_key=_idem())
            assert st == 200, (day, st, res)
            sim.amend_advisory(aid, day=day, ranges=ranges, severity=sev)

        for aid in ev.get("withdrawals", ()):
            st, res = _req(base_url, "POST", f"/advisories/{aid}/withdrawal", {"day": day}, token=feed, idem_key=_idem())
            assert st == 200, (day, st, res)
            sim.withdraw_advisory(aid, day=day)

        for aid, since in ev.get("exploited", ()):
            body = {"day": day}
            if since is not None:
                body["since"] = since
            st, res = _req(base_url, "POST", f"/advisories/{aid}/exploited", body, token=feed, idem_key=_idem())
            assert st == 200, (day, st, res)
            sim.mark_exploited(aid, day=day, since=since)

        for eco, pkg, ver in ev.get("yanks", ()):
            st, res = _req(base_url, "POST", "/yanks", {"ecosystem": eco, "package": pkg, "version": ver, "day": day}, token=feed, idem_key=_idem())
            assert st == 200, (day, st, res)
            sim.yank(eco, pkg, ver, day=day)

        for d, pkgs in ev.get("scans", ()):
            st, res = _req(base_url, "POST", f"/deployments/{d}/scans", {"day": day, "packages": pkgs}, token=scanner, idem_key=_idem())
            assert st == 200, (day, st, res)
            sim.scan(d, pkgs, day=day)

        for d, pkgs, sday in ev.get("late_scans", ()):
            st, res = _req(base_url, "POST", f"/deployments/{d}/scans", {"day": sday, "packages": pkgs}, token=scanner, idem_key=_idem())
            assert st == 200, (day, st, res)
            sim.scan(d, pkgs, day=sday)

        for d, aid, until in ev.get("acceptances", ()):
            st, res = _req(base_url, "POST", "/acceptances", {"deployment_id": d, "advisory_id": aid, "until": until, "day": day}, token=ops, idem_key=_idem())
            assert st in (201, 409), (day, st, res)
            if st == 201:
                sim.add_acceptance(d, aid, from_day=day, until_day=until)

        if day in plan_slots:
            slots = plan_slots[day]
            exps = sim.exposures(day)
            t0 = time.perf_counter()
            st, res = _req(base_url, "POST", "/plans", {"day": day, "slots": slots}, token=ops, idem_key=_idem())
            plan_ms.append((time.perf_counter() - t0) * 1000.0)
            assert st == 201, (day, st, res)
            upgrades = res["plan"]["upgrades"]
            validate_plan_rules(
                day, slots, sim.deployments, sim.releases, sim.advisories,
                exps, sim.yanked, set(), upgrades, version_key, sim.release_requires,
            )
            by_dep = {}
            for u in upgrades:
                by_dep.setdefault(u["deployment_id"], {})[(u["ecosystem"], u["package"])] = u["version"]
            for d, up_map in by_dep.items():
                new_pkgs = []
                for item in sim.deployments[d]["packages"]:
                    k = (item["ecosystem"], item["package"])
                    new_pkgs.append({
                        "ecosystem": k[0],
                        "package": k[1],
                        "version": up_map.get(k, item["version"]),
                    })
                st2, r2 = _req(base_url, "POST", f"/deployments/{d}/scans", {"day": day, "packages": new_pkgs}, token=scanner, idem_key=_idem())
                assert st2 == 200, (day, d, st2, r2)
                sim.scan(d, new_pkgs, day=day)

        t0 = time.perf_counter()
        st, sum_res = _req(base_url, "GET", "/summary", token=ops)
        summary_ms.append((time.perf_counter() - t0) * 1000.0)
        assert st == 200, (day, st, sum_res)
        sim_loss = sim.day_loss(day)
        assert sum_res["risk"] == sim_loss, f"day {day} live risk {sum_res['risk']} != sim {sim_loss}"
        total_loss += sum_res["risk"]

    return {
        "loss": total_loss,
        "plan_max_ms": max(plan_ms) if plan_ms else 0.0,
        "summary_max_ms": max(summary_ms) if summary_ms else 0.0,
    }


def main():
    base_url = os.environ.get("EXPOSURE_BASE_URL", "http://127.0.0.1:8080").rstrip("/")
    st, h = _req(base_url, "GET", "/health")
    assert st == 200, (st, h)

    for fn in (scenario_accepted_expiry_gap, scenario_amendments_withdrawals_and_failures):
        sc = fn()
        # Run live service with 0% failure prob to match exact deterministic trajectory
        sc_det = dict(sc)
        sc_det.pop("upgrade_fail_prob", None)
        ref = simulate_quarter(sc_det, reference_plan, check_rules=True)
        live = run_live_scenario(base_url, sc_det)
        gain_pct = ((ref["loss"] - live["loss"]) / ref["loss"] * 100.0) if ref["loss"] > 0 else 0.0
        assert live["loss"] <= ref["loss"], f"{sc['name']} live={live['loss']} > ref={ref['loss']}"
        assert live["plan_max_ms"] < 500.0, live
        assert live["summary_max_ms"] < 500.0, live
        print(
            f"LIVE {sc['name']:<32} | ref={ref['loss']:>9,d} | live={live['loss']:>9,d} | "
            f"gain={gain_pct:>6.2f}% | plan_max={live['plan_max_ms']:>5.1f}ms | sum_max={live['summary_max_ms']:>5.1f}ms"
        )
    print("LIVE SERVICE BENCHMARK PASSED!")


if __name__ == "__main__":
    main()
