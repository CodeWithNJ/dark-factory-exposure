"""Docker lifecycle, network isolation, SIGKILL crash/restart durability, and Stage-3 -> Stage-4 migration checks.

Run inside WSL with Docker available (from repo root):
    python3 -B stage-4/tests/test_lifecycle_docker_s4.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid


REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
STAGE3_DIR = os.path.join(REPO_ROOT, "stage-3")
STAGE4_DIR = os.path.join(REPO_ROOT, "stage-4")


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def http_req(base: str, method: str, path: str, body: object = None, token: str | None = None, idem: str | None = None, timeout: float = 10.0):
    hdrs = {}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if idem:
        hdrs["Idempotency-Key"] = idem
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    r = urllib.request.Request(f"{base}{path}", data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, json.loads(raw.decode("utf-8")) if raw else None


def wait_healthy(base: str, timeout: float = 60.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            st, _ = http_req(base, "GET", "/health", timeout=2.0)
            if st == 200:
                return time.monotonic() - t0
        except Exception:
            pass
        time.sleep(0.15)
    raise RuntimeError(f"service at {base} not healthy within {timeout}s")


def host_port(cname: str) -> int:
    out = run(["docker", "port", cname, "8080/tcp"]).stdout.strip().splitlines()[0]
    return int(out.rsplit(":", 1)[1])


def mem_usage(cname: str) -> str:
    return run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", cname]).stdout.strip()


def main() -> int:
    suffix = uuid.uuid4().hex[:8]
    img3 = f"exp-s3-mig-{suffix}"
    img4 = f"exp-s4-gate-{suffix}"
    c3 = f"exp-c3-{suffix}"
    c4 = f"exp-c4-{suffix}"
    c4_net = f"exp-c4-net-{suffix}"

    try:
        run(["docker", "build", "-t", img3, STAGE3_DIR])
        run(["docker", "build", "-t", img4, STAGE4_DIR])

        # 1. Verify --network none, 2 CPUs, 3 GiB startup & health
        run([
            "docker", "run", "-d", "--name", c4_net,
            "--cpus", "2", "--memory", "3g", "--network", "none",
            "-e", "PORT=8080", "-p", "127.0.0.1::8080", img4,
        ])
        b4_net = f"http://127.0.0.1:{host_port(c4_net)}"
        startup_s = wait_healthy(b4_net, timeout=60.0)
        assert startup_s <= 60.0
        mem_idle = mem_usage(c4_net)
        print(f"Stage 4 --network none healthy in {startup_s:.3f}s, mem={mem_idle}")

        # 2. SIGKILL crash & restart durability for Stage 4 operations
        run([
            "docker", "run", "-d", "--name", c4,
            "--cpus", "2", "--memory", "3g",
            "-e", "PORT=8080", "-p", "127.0.0.1::8080", img4,
        ])
        b4 = f"http://127.0.0.1:{host_port(c4)}"
        wait_healthy(b4, timeout=60.0)

        feed, scan, ops, t1 = "f4", "s4", "o4", "t4"
        st, _ = http_req(b4, "POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": t1}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": feed, "scanner_token": scan, "ops_token": ops,
        })
        assert st == 204

        http_req(b4, "POST", "/releases", {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}, token=feed, idem="r1")
        http_req(b4, "POST", "/releases", {"ecosystem": "plain", "package": "libz", "version": "1.2.0", "day": 0}, token=feed, idem="r2")
        http_req(b4, "POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 70, "likelihood": 500, "day": 1,
        }, token=feed, idem="a1")
        http_req(b4, "POST", "/advisories", {
            "advisory_id": "A2", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 50, "likelihood": 200, "day": 1,
        }, token=feed, idem="a2")
        http_req(b4, "POST", "/deployments/d1/scans", {
            "day": 10, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        }, token=scan, idem="sc10")
        st, sc_late_res = http_req(b4, "POST", "/deployments/d1/scans", {
            "day": 4, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
        }, token=scan, idem="sc4")
        assert st == 200
        st, am_res = http_req(b4, "POST", "/advisories/A1/amendments", {"day": 11, "severity": 92}, token=feed, idem="am11")
        assert st == 200
        st, wd_res = http_req(b4, "POST", "/advisories/A2/withdrawal", {"day": 12}, token=feed, idem="wd12")
        assert st == 200
        st, ex_res = http_req(b4, "POST", "/advisories/A1/exploited", {"day": 13, "since": 6}, token=feed, idem="ex13")
        assert st == 200
        st, ac_res = http_req(b4, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 13}, token=t1, idem="ac13")
        assert st == 201

        _, sum_before = http_req(b4, "GET", "/summary", token=ops)
        _, exp_before = http_req(b4, "GET", "/exposures", token=ops)
        _, kn_before = http_req(b4, "GET", "/exposures?as_of=5&known=10", token=ops)

        # Force SIGKILL and restart
        run(["docker", "kill", "-s", "SIGKILL", c4])
        run(["docker", "start", c4])
        b4 = f"http://127.0.0.1:{host_port(c4)}"
        wait_healthy(b4, timeout=60.0)

        _, sum_after = http_req(b4, "GET", "/summary", token=ops)
        _, exp_after = http_req(b4, "GET", "/exposures", token=ops)
        _, kn_after = http_req(b4, "GET", "/exposures?as_of=5&known=10", token=ops)
        assert sum_after == sum_before, f"summary lost across SIGKILL: {sum_after} vs {sum_before}"
        assert exp_after == exp_before, f"exposures lost across SIGKILL: {exp_after} vs {exp_before}"
        assert kn_after == kn_before, f"known view lost across SIGKILL: {kn_after} vs {kn_before}"

        # Replay all Stage 4 idempotency keys after SIGKILL
        st, r_sc = http_req(b4, "POST", "/deployments/d1/scans", {"day": 4, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]}, token=scan, idem="sc4")
        assert st == 200 and r_sc == sc_late_res
        st, r_am = http_req(b4, "POST", "/advisories/A1/amendments", {"day": 11, "severity": 92}, token=feed, idem="am11")
        assert st == 200 and r_am == am_res
        st, r_wd = http_req(b4, "POST", "/advisories/A2/withdrawal", {"day": 12}, token=feed, idem="wd12")
        assert st == 200 and r_wd == wd_res
        st, r_ex = http_req(b4, "POST", "/advisories/A1/exploited", {"day": 13, "since": 6}, token=feed, idem="ex13")
        assert st == 200 and r_ex == ex_res
        st, r_ac = http_req(b4, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 13}, token=t1, idem="ac13")
        assert st == 201 and r_ac == ac_res
        print("SIGKILL crash & recovery check PASSED")

        # 3. Stage-3 -> Stage-4 migration test
        run([
            "docker", "run", "-d", "--name", c3,
            "--cpus", "2", "--memory", "3g",
            "-e", "PORT=8080", "-p", "127.0.0.1::8080", img3,
        ])
        b3 = f"http://127.0.0.1:{host_port(c3)}"
        wait_healthy(b3, timeout=60.0)

        s3_feed, s3_scan, s3_ops, s3_t1 = "m3-feed", "m3-scan", "m3-ops", "m3-t1"
        st, _ = http_req(b3, "POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": s3_t1}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": s3_feed, "scanner_token": s3_scan, "ops_token": s3_ops,
        })
        assert st == 204
        http_req(b3, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}, token=s3_feed, idem="s3-r1")
        http_req(b3, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}, token=s3_feed, idem="s3-r2")
        http_req(b3, "POST", "/releases", {
            "ecosystem": "heron", "package": "app", "version": "1.0", "day": 0,
            "requires": [{"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0"}}],
        }, token=s3_feed, idem="s3-r3")
        k_s3_adv = "s3-adv-key"
        st, s3_adv = http_req(b3, "POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 500, "day": 2,
        }, token=s3_feed, idem=k_s3_adv)
        assert st == 201
        http_req(b3, "POST", "/deployments/d1/scans", {
            "day": 8, "packages": [
                {"ecosystem": "heron", "package": "app", "version": "1.0"},
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
            ],
        }, token=s3_scan, idem="s3-sc8")

        _, s3_summ = http_req(b3, "GET", "/summary", token=s3_ops)
        st, s3_export = http_req(b3, "GET", "/_test/export")
        assert st == 200

        # Import Stage-3 export into Stage 4 container
        st, imp_res = http_req(b4, "POST", "/_test/import", s3_export)
        assert st == 204, f"Stage 3->4 import failed: {st} {imp_res}"

        # Advisory has amended_day=null, withdrawn_day=null; exposure has accepted_until=null & via=["app"]
        st, s4_adv_get = http_req(b4, "GET", "/advisories/A1", token=s3_ops)
        assert st == 200
        assert s4_adv_get["advisory"]["amended_day"] is None
        assert s4_adv_get["advisory"]["withdrawn_day"] is None
        _, s4_exps = http_req(b4, "GET", "/exposures", token=s3_ops)
        assert len(s4_exps["exposures"]) == 1
        assert s4_exps["exposures"][0]["via"] == ["app"]
        assert s4_exps["exposures"][0]["accepted_until"] is None
        _, s4_summ = http_req(b4, "GET", "/summary", token=s3_ops)
        assert s4_summ == s3_summ

        # Pre-export Stage-3 idempotency key must replay exact Stage-3 response (no Stage-4 fields)
        st, s4_adv_rep = http_req(b4, "POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 500, "day": 2,
        }, token=s3_feed, idem=k_s3_adv)
        assert st == 201 and s4_adv_rep == s3_adv, f"Stage 3->4 replay mismatch: {s4_adv_rep} vs {s3_adv}"

        # Scan dated before Stage-3 highest day (8) must be 409 stale_time (even though within 14 days!)
        st, b_scan_early = http_req(b4, "POST", "/deployments/d1/scans", {
            "day": 7, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}],
        }, token=s3_scan, idem="s4-early-scan")
        assert st == 409 and b_scan_early["error"]["code"] == "stale_time", f"expected stale_time, got {st} {b_scan_early}"

        # as_of and known before Stage-3 highest day (8) must be 422 validation_failed
        st, b_asof_early = http_req(b4, "GET", "/summary?as_of=7", token=s3_ops)
        assert st == 422 and b_asof_early["error"]["code"] == "validation_failed"
        st, b_known_early = http_req(b4, "GET", "/exposures?as_of=8&known=7", token=s3_ops)
        assert st == 422 and b_known_early["error"]["code"] == "validation_failed"
        st, s4_k8 = http_req(b4, "GET", "/summary?as_of=8&known=8", token=s3_ops)
        assert st == 200 and s4_k8 == s3_summ

        # Continue quarter on day 12: accept & amend; late scan on day 8 (>= 8) allowed, day 7 (< 8) still 409 stale_time
        st, _ = http_req(b4, "POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12}, token=s3_t1, idem="s4-acc")
        assert st == 201
        st, _ = http_req(b4, "POST", "/deployments/d1/scans", {
            "day": 8, "packages": [{"ecosystem": "heron", "package": "app", "version": "1.0"}, {"ecosystem": "heron", "package": "libz", "version": "1.0"}],
        }, token=s3_scan, idem="s4-day8-ok")
        assert st == 200
        st, b_still_early = http_req(b4, "POST", "/deployments/d1/scans", {
            "day": 7, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}],
        }, token=s3_scan, idem="s4-day7-still-bad")
        assert st == 409 and b_still_early["error"]["code"] == "stale_time"

        print("Stage 4 Docker lifecycle, SIGKILL recovery, and Stage-3->Stage-4 migration PASSED")
        return 0
    finally:
        for cname in (c3, c4, c4_net):
            subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for iname in (img3, img4):
            subprocess.run(["docker", "rmi", "-f", iname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
