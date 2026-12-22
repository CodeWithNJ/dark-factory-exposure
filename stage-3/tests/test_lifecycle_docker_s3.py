"""Docker lifecycle, SIGKILL crash/restart durability, and Stage-2 -> Stage-3 migration checks.

Run inside WSL with Docker available (from repo root):
    python3 -B stage-3/tests/test_lifecycle_docker_s3.py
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
STAGE2_DIR = os.path.join(REPO_ROOT, "stage-2")
STAGE3_DIR = os.path.join(REPO_ROOT, "stage-3")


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
    img2 = f"examiner-s2:{suffix}"
    img3 = f"examiner-s3:{suffix}"
    c2 = f"examiner-c2-{suffix}"
    c3 = f"examiner-c3-{suffix}"
    c3_net = f"examiner-c3net-{suffix}"
    p2 = 18921
    p3 = 18922
    b2 = f"http://127.0.0.1:{p2}"
    b3 = f"http://127.0.0.1:{p3}"

    try:
        print("Building stage-2 and stage-3 images...")
        run(["docker", "build", "-t", img2, STAGE2_DIR])
        run(["docker", "build", "-t", img3, STAGE3_DIR])

        # Verify stage-3 boots cleanly with --network none and 2 vCPU / 3 GiB
        run([
            "docker", "run", "-d", "--name", c3_net,
            "--network=none", "--cpus=2", "--memory=3g",
            "-e", "PORT=8080",
            img3,
        ])
        t0 = time.monotonic()
        net_ok = False
        while time.monotonic() - t0 < 60.0:
            res = run([
                "docker", "exec", c3_net,
                "python3", "-c", "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/health').status)",
            ], check=False)
            if res.returncode == 0 and res.stdout.strip() == "200":
                net_ok = True
                break
            time.sleep(0.2)
        assert net_ok, "stage-3 failed health check under --network=none"
        run(["docker", "rm", "-f", c3_net], check=False)

        # Start Stage 3 with 2 CPUs, 3 GiB RAM, and verify startup < 60s
        run([
            "docker", "run", "-d", "--name", c3,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=8080", "-p", f"{p3}:8080",
            img3,
        ])
        startup_s = wait_healthy(b3, timeout=60.0)
        print(f"Stage 3 healthy in {startup_s:.2f}s")
        assert startup_s < 60.0

        feed, scan, ops, t1 = "lf3-feed", "lf3-scan", "lf3-ops", "lf3-t1"
        st, _ = http_req(b3, "POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": t1}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": feed, "scanner_token": scan, "ops_token": ops,
        })
        assert st == 204

        k_ok = f"ok-{suffix}"
        k_ref = f"ref-{suffix}"
        st, r1 = http_req(b3, "POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1,
        }, token=feed, idem=k_ok)
        assert st == 201
        st, ref1 = http_req(b3, "POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1,
        }, token=feed, idem=k_ref)
        assert st == 409
        st, _ = http_req(b3, "POST", "/releases", {
            "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 1,
            "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
        }, token=feed, idem=f"rel-api-{suffix}")
        assert st == 201
        st, _ = http_req(b3, "POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 80, "likelihood": 100, "day": 2,
        }, token=feed, idem=f"adv-{suffix}")
        assert st == 201
        st, _ = http_req(b3, "POST", "/deployments/d1/scans", {
            "day": 2,
            "packages": [
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            ],
        }, token=scan, idem=f"sc2-{suffix}")
        assert st == 200
        # On day 5, remove api (still exposed on libz)
        st, _ = http_req(b3, "POST", "/deployments/d1/scans", {
            "day": 5,
            "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
        }, token=scan, idem=f"sc5-{suffix}")
        assert st == 200

        stat_out = run(["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", c3]).stdout.strip()
        print(f"Stage 3 MemUsage before SIGKILL: {stat_out}")

        # SIGKILL crash & restart
        run(["docker", "kill", "-s", "KILL", c3])
        run(["docker", "start", c3])
        wait_healthy(b3, timeout=60.0)

        # Verify historical as_of=2 (via=["api"]) and current day=5 (via=["libz"]) survived SIGKILL
        st, ex2 = http_req(b3, "GET", "/exposures?as_of=2", token=ops)
        assert st == 200 and ex2["exposures"][0]["via"] == ["api"], f"post-SIGKILL as_of=2 failed: {ex2}"
        st, ex5 = http_req(b3, "GET", "/exposures?as_of=5", token=ops)
        assert st == 200 and ex5["exposures"][0]["via"] == ["libz"], f"post-SIGKILL as_of=5 failed: {ex5}"

        # Verify idempotency replays (success & refusal) survived SIGKILL
        st, r1_rep = http_req(b3, "POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1,
        }, token=feed, idem=k_ok)
        assert st == 201 and r1_rep == r1, f"ok replay mismatch: {st} {r1_rep}"
        st, ref_rep = http_req(b3, "POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1,
        }, token=feed, idem=k_ref)
        assert st == 409 and ref_rep == ref1, f"refusal replay mismatch: {st} {ref_rep}"

        # Stage-2 -> Stage-3 migration check
        run([
            "docker", "run", "-d", "--name", c2,
            "--cpus=2", "--memory=3g",
            "-e", "PORT=8080", "-p", f"{p2}:8080",
            img2,
        ])
        wait_healthy(b2, timeout=60.0)

        s2_feed, s2_scan, s2_ops, s2_t1 = "s2-feed", "s2-scan", "s2-ops", "s2-t1"
        st, _ = http_req(b2, "POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": s2_t1}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": s2_feed, "scanner_token": s2_scan, "ops_token": s2_ops,
        })
        assert st == 204
        k_s2 = f"s2-rel-{suffix}"
        st, s2_rel = http_req(b2, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}, token=s2_feed, idem=k_s2)
        assert st == 201 and "requires" not in s2_rel["release"]
        http_req(b2, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}, token=s2_feed, idem=f"s2-r2-{suffix}")
        http_req(b2, "POST", "/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 80, "likelihood": 500, "day": 2}, token=s2_feed, idem=f"s2-adv-{suffix}")
        http_req(b2, "POST", "/deployments/d1/scans", {"day": 6, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, token=s2_scan, idem=f"s2-scn-{suffix}")
        _, s2_summ = http_req(b2, "GET", "/summary", token=s2_ops)
        st, s2_export = http_req(b2, "GET", "/_test/export")
        assert st == 200

        # Import Stage-2 export into Stage-3
        st, imp_resp = http_req(b3, "POST", "/_test/import", s2_export)
        assert st == 204, f"Stage 2->3 import failed: {st} {imp_resp}"

        _, s3_summ = http_req(b3, "GET", "/summary", token=s2_ops)
        assert s3_summ == s2_summ, f"migrated summary mismatch: {s3_summ} vs {s2_summ}"

        _, s3_exps = http_req(b3, "GET", "/exposures", token=s2_ops)
        assert len(s3_exps["exposures"]) == 1
        assert s3_exps["exposures"][0]["via"] == ["libz"]

        # as_of before highest day in Stage-2 export (6) must be 422; as_of == 6 must be 200
        st, b_early = http_req(b3, "GET", "/summary?as_of=5", token=s2_ops)
        assert st == 422 and b_early["error"]["code"] == "validation_failed", f"expected 422 for as_of=5, got {st} {b_early}"
        st, s_6 = http_req(b3, "GET", "/summary?as_of=6", token=s2_ops)
        assert st == 200 and s_6 == s2_summ

        # Pre-export Stage-2 key replays exact Stage-2 response (no 'requires' key!)
        st, s3_rel_rep = http_req(b3, "POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 1}, token=s2_feed, idem=k_s2)
        assert st == 201 and s3_rel_rep == s2_rel, f"Stage 2->3 replay mismatch: {s3_rel_rep} vs {s2_rel}"

        # Continue quarter in Stage 3 on day 8 with requires
        st, _ = http_req(b3, "POST", "/releases", {
            "ecosystem": "heron", "package": "app", "version": "1.0", "day": 8,
            "requires": [{"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0"}}],
        }, token=s2_feed, idem=f"s3-app-{suffix}")
        assert st == 201
        st, b_still_early = http_req(b3, "GET", "/exposures?as_of=5", token=s2_ops)
        assert st == 422
        st, _ = http_req(b3, "GET", "/exposures?as_of=8", token=s2_ops)
        assert st == 200

        print("Stage 3 Docker lifecycle, SIGKILL recovery, and Stage-2->Stage-3 migration PASSED")
        return 0
    finally:
        for cname in (c2, c3, c3_net):
            subprocess.run(["docker", "rm", "-f", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for iname in (img2, img3):
            subprocess.run(["docker", "rmi", "-f", iname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    sys.exit(main())
