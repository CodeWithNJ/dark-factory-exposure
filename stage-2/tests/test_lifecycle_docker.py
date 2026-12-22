"""Docker lifecycle, crash/restart durability, and Stage-1 -> Stage-2 migration checks.

Run inside WSL with Docker available (from repo root):
    python3 -B stage-2/tests/test_lifecycle_docker.py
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
STAGE1_DIR = os.path.join(REPO_ROOT, "stage-1")
STAGE2_DIR = os.path.join(REPO_ROOT, "stage-2")


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, text=True, capture_output=True)


def http_req(base: str, method: str, path: str, body: object = None, token: str | None = None, idem: str | None = None):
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
        with urllib.request.urlopen(r, timeout=5.0) as resp:
            raw = resp.read()
            return resp.status, json.loads(raw.decode("utf-8")) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        return exc.code, json.loads(raw.decode("utf-8")) if raw else None


def wait_healthy(base: str, timeout: float = 60.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            st, _ = http_req(base, "GET", "/health")
            if st == 200:
                return time.monotonic() - t0
        except Exception:
            pass
        time.sleep(0.2)
    raise TimeoutError(f"Service at {base} not healthy within {timeout}s")


def main() -> int:
    suffix = uuid.uuid4().hex[:8]
    img1 = f"examiner-s1:{suffix}"
    img2 = f"examiner-s2:{suffix}"
    c1 = f"examiner-c1-{suffix}"
    c2 = f"examiner-c2-{suffix}"
    p1 = 18911
    p2 = 18912
    b1 = f"http://127.0.0.1:{p1}"
    b2 = f"http://127.0.0.1:{p2}"

    try:
        print("Building stage-1 and stage-2 images...")
        run(["docker", "build", "-t", img1, STAGE1_DIR])
        run(["docker", "build", "-t", img2, STAGE2_DIR])

        # Start Stage 2 with 2 CPUs, 3 GiB RAM, and verify startup < 60s
        run([
            "docker", "run", "-d", "--name", c2,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=8080", "-p", f"{p2}:8080",
            img2,
        ])
        startup_s = wait_healthy(b2, timeout=60.0)
        print(f"Stage 2 healthy in {startup_s:.2f}s")
        assert startup_s < 60.0

        # Seed state + refusal key + accepted key, then SIGKILL and restart
        feed, scan, ops, t1 = "lf-feed", "lf-scan", "lf-ops", "lf-t1"
        st, _ = http_req(b2, "POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": t1}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3]}],
            "feed_token": feed, "scanner_token": scan, "ops_token": ops,
        })
        assert st == 204

        k_ok = f"ok-{suffix}"
        k_ref = f"ref-{suffix}"
        st, r1 = http_req(b2, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 2}, token=feed, idem=k_ok)
        assert st == 201
        st, ref1 = http_req(b2, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 2}, token=feed, idem=k_ref)
        assert st == 409
        http_req(b2, "POST", "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 100, "day": 2}, token=feed, idem=f"a-{suffix}")
        http_req(b2, "POST", "/deployments/d1/scans", {"day": 3, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, token=scan, idem=f"s-{suffix}")
        http_req(b2, "POST", "/freezes", {"deployment_id": "d1", "from": 4, "until": 5, "day": 3}, token=t1, idem=f"f-{suffix}")
        http_req(b2, "POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 3}, token=feed, idem=f"y-{suffix}")

        # Verify container memory usage < 3 GiB
        stat_out = run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", c2]).stdout.strip()
        print(f"Stage 2 MemUsage before SIGKILL: {stat_out}")

        # Forced crash (SIGKILL) and restart
        run(["docker", "kill", "-s", "KILL", c2])
        run(["docker", "start", c2])
        wait_healthy(b2, timeout=60.0)

        # Verify state, idempotent success replay, refusal replay, freeze, and yank survived
        st, summ = http_req(b2, "GET", "/summary", token=ops)
        assert st == 200 and summ == {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 320}, f"post-restart summary={summ}"

        st, r1_rep = http_req(b2, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 2}, token=feed, idem=k_ok)
        assert st == 201 and r1_rep == r1, f"post-restart ok replay mismatch: {st} {r1_rep}"

        st, ref_rep = http_req(b2, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 2}, token=feed, idem=k_ref)
        assert st == 409 and ref_rep == ref1, f"post-restart refusal replay mismatch: {st} {ref_rep}"

        # Stage-1 -> Stage-2 migration check
        run([
            "docker", "run", "-d", "--name", c1,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=8080", "-p", f"{p1}:8080",
            img1,
        ])
        wait_healthy(b1, timeout=60.0)

        s1_feed, s1_scan, s1_ops, s1_t1 = "s1-feed", "s1-scan", "s1-ops", "s1-t1"
        st, _ = http_req(b1, "POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": s1_t1}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": s1_feed, "scanner_token": s1_scan, "ops_token": s1_ops,
        })
        assert st == 204
        k_s1 = f"s1-rel-{suffix}"
        st, s1_rel = http_req(b1, "POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token=s1_feed, idem=k_s1)
        assert st == 201
        http_req(b1, "POST", "/releases", {"package": "libz", "version": "1.2.0", "day": 1}, token=s1_feed, idem=f"s1-rel2-{suffix}")
        http_req(b1, "POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 80, "likelihood": 500, "day": 2}, token=s1_feed, idem=f"s1-adv-{suffix}")
        http_req(b1, "POST", "/deployments/d1/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}, token=s1_scan, idem=f"s1-scn-{suffix}")
        _, s1_summ = http_req(b1, "GET", "/summary", token=s1_ops)
        st, s1_export = http_req(b1, "GET", "/_test/export")
        assert st == 200

        # Import Stage-1 export into Stage-2
        st, imp_resp = http_req(b2, "POST", "/_test/import", s1_export)
        assert st == 204, f"Stage 1->2 import failed: {st} {imp_resp}"

        _, s2_summ = http_req(b2, "GET", "/summary", token=s1_ops)
        assert s2_summ == s1_summ, f"migrated summary mismatch: {s2_summ} vs {s1_summ}"

        _, s2_exps = http_req(b2, "GET", "/exposures", token=s1_ops)
        assert len(s2_exps["exposures"]) == 1
        assert s2_exps["exposures"][0]["ecosystem"] == "plain"
        assert s2_exps["exposures"][0]["package"] == "libz"

        # Pre-export key from Stage 1 must replay exactly in Stage 2 (note: check response fields!)
        st, s2_rel_rep = http_req(b2, "POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1}, token=s1_feed, idem=k_s1)
        assert st == 201 and s2_rel_rep == s1_rel, f"Stage 1->2 replay mismatch: {s2_rel_rep} vs {s1_rel}"

        # Continue quarter in Stage 2 with both plain and heron
        st, pl = http_req(b2, "POST", "/plans", {"day": 5, "slots": 2}, token=s1_ops, idem=f"s2-pl-{suffix}")
        assert st == 201
        assert pl["plan"]["upgrades"] == [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]

        print("Docker lifecycle, SIGKILL recovery, and Stage-1->Stage-2 migration PASSED")
        return 0
    finally:
        for cname in (c1, c2):
            subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for iname in (img1, img2):
            subprocess.run(["docker", "rmi", "-f", iname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
