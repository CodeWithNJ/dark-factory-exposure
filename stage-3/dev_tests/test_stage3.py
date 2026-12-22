import json
import os
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import domain
import server


def validate_plan_rules(day, slots, fleet, upgrades):
    used_dp = set()
    used_slots = set()
    plain_count = 0
    by_dep = {}
    for u in upgrades:
        d, eco, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        assert d not in {
            dep for dep, spans in fleet.freezes.items()
            if any(lo <= day <= hi for lo, hi in spans)
        }
        assert day % 7 in fleet.deployments[d]["windows"]
        assert (d, eco, p) not in used_dp
        used_dp.add((d, eco, p))
        assert (eco, p, v) not in fleet.yanked
        assert (eco, p) in fleet.inventory[d]
        cur_v = fleet.inventory[d][(eco, p)]
        assert domain.version_key(eco, v) > domain.version_key(eco, cur_v)
        assert v in fleet.releases.get((eco, p), ())
        if eco == "plain":
            plain_count += 1
        else:
            used_slots.add((eco, p, v))
        by_dep.setdefault(d, {})[(eco, p)] = v
    total_slots = plain_count + len(used_slots)
    assert total_slots <= slots

    # Check Rule 3 for each deployment's combined upgrades
    for d, up_map in by_dep.items():
        after_inv = dict(fleet.inventory[d])
        after_inv.update(up_map)
        for (eco, p) in up_map:
            vk = domain.version_key(eco, after_inv[(eco, p)])
            for req in fleet.release_reqs.get((eco, p, vk), ()):
                q = req["package"]
                assert (eco, q) in after_inv
                q_vk = domain.version_key(eco, after_inv[(eco, q)])
                r = req["range"]
                assert (r["introduced"] is None or domain.version_key(eco, r["introduced"]) <= q_vk)
                assert (r["fixed"] is None or q_vk < domain.version_key(eco, r["fixed"]))
        for (eco, r_pkg), r_ver in after_inv.items():
            r_vk = domain.version_key(eco, r_ver)
            for req in fleet.release_reqs.get((eco, r_pkg, r_vk), ()):
                q = req["package"]
                if (eco, q) in up_map:
                    q_vk = domain.version_key(eco, after_inv[(eco, q)])
                    rng = req["range"]
                    assert (rng["introduced"] is None or domain.version_key(eco, rng["introduced"]) <= q_vk)
                    assert (rng["fixed"] is None or q_vk < domain.version_key(eco, rng["fixed"]))


def _start_server():
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    os.environ["DB"] = db_path
    store = server.Store()
    server.store = store
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    def req(method, path, body=None, token=None, key=None):
        headers = {}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if key:
            headers["Idempotency-Key"] = key
        r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                raw = resp.read().decode()
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            return e.code, (json.loads(raw) if raw else None)

    return srv, store, db_path, req


def test_requires_and_via():
    srv, store, db_path, req = _start_server()
    try:
        seed = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
        }
        st, _ = req("POST", "/_test/reset", seed)
        assert st == 204

        # Validation failures on release requires
        bad_releases = [
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
             "requires": [{"package": "app", "range": {"introduced": None, "fixed": None}}]},
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
             "requires": [
                 {"package": "libz", "range": {"introduced": None, "fixed": None}},
                 {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}},
             ]},
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
             "requires": [{"package": f"p{i}", "range": {"introduced": None, "fixed": None}} for i in range(11)]},
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}]},
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None}, "extra": 1}]},
        ]
        for idx, b in enumerate(bad_releases):
            st, res = req("POST", "/releases", b, "tok-feed", f"bad-{idx}")
            assert st == 422 and res["error"]["code"] == "validation_failed"

        # Yank rejects requires
        st, _ = req("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, "tok-feed", "r-libz-1")
        assert st == 201
        st, res = req("POST", "/yanks", {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}, "tok-feed", "y-bad")
        assert st == 422

        # Release with no requires always shows requires: []
        st, res = req("GET", "/exposures", token="tok-ops")
        assert st == 200 and res == {"exposures": [], "has_more": False}

        st, res = req("POST", "/releases", {"ecosystem": "wren", "package": "libz", "version": "1.4.0", "day": 0}, "tok-feed", "r-libz-14")
        assert st == 201 and res["release"]["requires"] == []

        # Graph: api -> libz, worker -> libz (with range that does NOT hold, still counts as requires for via!),
        # app -> api, cyc-a <-> cyc-b, util -> missing-pkg, heron/libz (different ecosystem)
        for idx, body in enumerate([
            {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": None}}]},
            {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0,
             "requires": [{"package": "api", "range": {"introduced": None, "fixed": None}}]},
            {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0", "day": 0,
             "requires": [{"package": "cyc-b", "range": {"introduced": None, "fixed": None}}]},
            {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0", "day": 0,
             "requires": [{"package": "cyc-a", "range": {"introduced": None, "fixed": None}}]},
            {"ecosystem": "wren", "package": "util", "version": "1.0.0", "day": 0,
             "requires": [{"package": "not-installed", "range": {"introduced": None, "fixed": None}}]},
            {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0},
        ]):
            st, _ = req("POST", "/releases", body, "tok-feed", f"r-{idx}")
            assert st == 201

        st, _ = req("POST", "/deployments/d1/scans", {
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.4.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "app", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "cyc-a", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "cyc-b", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "util", "version": "1.0.0"},
                {"ecosystem": "heron", "package": "libz", "version": "1.0"},
            ]
        }, "tok-scan", "sc1")
        assert st == 200

        for idx, (aid, eco, pkg) in enumerate([
            ("A-libz", "wren", "libz"),
            ("A-api", "wren", "api"),
            ("A-app", "wren", "app"),
            ("A-cyc", "wren", "cyc-a"),
            ("A-util", "wren", "util"),
            ("A-heron", "heron", "libz"),
        ]):
            st, _ = req("POST", "/advisories", {
                "advisory_id": aid, "ecosystem": eco, "package": pkg,
                "ranges": [{"introduced": None, "fixed": "9.0.0" if eco == "wren" else "9.0"}],
                "severity": 50, "likelihood": 100, "day": 1
            }, "tok-feed", f"adv-{idx}")
            assert st == 201

        st, res = req("GET", "/exposures", token="tok-ops")
        assert st == 200
        by_aid = {e["advisory_id"]: e for e in res["exposures"]}
        assert by_aid["A-libz"]["via"] == ["app", "worker"]
        assert by_aid["A-api"]["via"] == ["app"]
        assert by_aid["A-app"]["via"] == ["app"]
        assert by_aid["A-cyc"]["via"] == []
        assert by_aid["A-util"]["via"] == ["util"]
        assert by_aid["A-heron"]["via"] == ["libz"]
    finally:
        srv.shutdown()
        srv.server_close()
        store.db.close()
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(db_path + ext):
                os.remove(db_path + ext)


def test_plans_spec_example_and_rule3_rule4():
    srv, store, db_path, req = _start_server()
    try:
        seed = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
        }
        assert req("POST", "/_test/reset", seed)[0] == 204
        # Spec example: libz 1.0.0, 1.1.0, 2.0.0; api 1.0.0 (req libz <1.1), 2.0.0 (req libz >=1.1);
        # worker 1.0.0 (req libz <1.1), 2.0.0 (req libz [1.1, 2.0))
        rels = [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0},
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0},
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]},
            {"ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": None, "fixed": "1.1.0"}}]},
            {"ecosystem": "wren", "package": "worker", "version": "2.0.0", "day": 0,
             "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]},
        ]
        for i, r in enumerate(rels):
            assert req("POST", "/releases", r, "tok-feed", f"rel-{i}")[0] == 201

        assert req("POST", "/deployments/d1/scans", {
            "day": 1,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            ]
        }, "tok-scan", "sc1")[0] == 200

        assert req("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 90, "likelihood": 500, "day": 1
        }, "tok-feed", "adv1")[0] == 201

        # With 2 slots, no set fits -> 0 upgrades
        st, res = req("POST", "/plans", {"day": 1, "slots": 2}, "tok-ops", "p1")
        assert st == 201 and res["plan"]["upgrades"] == []

        # With 3 slots, must upgrade libz->1.1.0, api->2.0.0, worker->2.0.0 together!
        st, res = req("POST", "/plans", {"day": 2, "slots": 3}, "tok-ops", "p2")
        assert st == 201
        ups = {(u["package"], u["version"]) for u in res["plan"]["upgrades"]}
        assert ups == {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")}
        with store.lock:
            validate_plan_rules(2, 3, store.fleet, res["plan"]["upgrades"])
    finally:
        srv.shutdown()
        srv.server_close()
        store.db.close()
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(db_path + ext):
                os.remove(db_path + ext)


def test_as_of_and_stage2_import_persistence():
    srv, store, db_path, req = _start_server()
    try:
        seed = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [1, 3]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [0]},
            ],
            "feed_token": "tok-feed", "scanner_token": "tok-scan", "ops_token": "tok-ops",
        }
        assert req("POST", "/_test/reset", seed)[0] == 204
        for i, r in enumerate([
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 1},
            {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 1},
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 1,
             "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "3.0.0"}}]},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0", "day": 1,
             "requires": [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "3.0.0"}}]},
        ]):
            assert req("POST", "/releases", r, "tok-feed", f"r-{i}")[0] == 201

        # Day 2: d1 scans libz 1.0.0 + api 1.0.0; advisory A1 (sev=90 -> fix_by = 2+7 = 9)
        assert req("POST", "/deployments/d1/scans", {
            "day": 2,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            ]
        }, "tok-scan", "sc-d2")[0] == 200
        assert req("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 90, "likelihood": 100, "day": 2
        }, "tok-feed", "adv-1")[0] == 201

        # Day 5: d1 scans libz 1.1.0 (still exposed!) + worker 1.0.0; criticality changes to 5
        assert req("POST", "/deployments/d1/scans", {
            "day": 5,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "1.1.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            ]
        }, "tok-scan", "sc-d5")[0] == 200
        assert req("POST", "/deployments/d1/changes", {"day": 5, "criticality": 5, "windows": [2, 4]}, "tok-ops", "ch-d5")[0] == 200

        # Day 10: A1 exploited (now overdue too since 10 > 9!)
        assert req("POST", "/advisories/A1/exploited", {"day": 10}, "tok-feed", "exp-10")[0] == 200

        # Day 12: d1 scans libz 2.0.0 (closed!)
        assert req("POST", "/deployments/d1/scans", {
            "day": 12,
            "packages": [
                {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            ]
        }, "tok-scan", "sc-d12")[0] == 200

        # Check day 0, 1, 2, 4, 5, 9, 10, 11, 12
        assert req("GET", "/deployments/d1?as_of=1", token="tok-t1")[1]["deployment"]["last_scan_day"] is None
        d_day3 = req("GET", "/deployments/d1?as_of=3", token="tok-t1")[1]["deployment"]
        assert d_day3["criticality"] == 2 and d_day3["windows"] == [1, 3] and d_day3["last_scan_day"] == 2
        d_day6 = req("GET", "/deployments/d1?as_of=6", token="tok-t1")[1]["deployment"]
        assert d_day6["criticality"] == 5 and d_day6["windows"] == [2, 4] and d_day6["last_scan_day"] == 5

        # Summary & exposures across days
        assert req("GET", "/summary?as_of=1", token="tok-ops")[1] == {"day": 1, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
        assert req("GET", "/summary?as_of=3", token="tok-ops")[1] == {"day": 3, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 180}
        e3 = req("GET", "/exposures?as_of=3", token="tok-ops")[1]["exposures"][0]
        assert e3["version"] == "1.0.0" and e3["via"] == ["api"] and not e3["exploited"] and not e3["overdue"]

        e6 = req("GET", "/exposures?as_of=6", token="tok-ops")[1]["exposures"][0]
        assert e6["version"] == "1.1.0" and e6["via"] == ["api", "worker"] and not e6["exploited"] and not e6["overdue"]
        assert req("GET", "/summary?as_of=6", token="tok-ops")[1] == {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450}

        # Day 9: not overdue (9 <= 9), not exploited
        assert req("GET", "/summary?as_of=9", token="tok-ops")[1] == {"day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 450}
        # Day 10: overdue (10 > 9) AND exploited (10 >= 10) -> 5 * 90 * 10 * 5 = 22500
        assert req("GET", "/summary?as_of=10", token="tok-ops")[1] == {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 1, "risk": 22500}
        # Day 12: closed
        assert req("GET", "/summary?as_of=12", token="tok-ops")[1] == {"day": 12, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}

        # Validation failures for as_of
        assert req("GET", "/summary?as_of=-1", token="tok-ops")[0] == 422
        assert req("GET", "/summary?as_of=13", token="tok-ops")[0] == 422
        assert req("GET", "/summary?as_of=abc", token="tok-ops")[0] == 422
        assert req("GET", "/deployments/unknown?as_of=999", token="tok-ops")[0] == 404
        assert req("GET", "/deployments/d2?as_of=999", token="tok-t1")[0] == 404
        assert req("GET", "/deployments/d1?as_of=999", token="tok-t1")[0] == 422
        assert req("GET", "/exposures?as_of=999&deployment_id=unknown", token="tok-ops")[0] == 422

        # Stage-3 export -> import preserves day 0 as_of
        exp3 = req("GET", "/_test/export")[1]
        assert req("POST", "/_test/import", exp3)[0] == 204
        assert req("GET", "/summary?as_of=3", token="tok-ops")[0] == 200

        # Stage-2 import sets min_as_of = highest day (e.g. day 5) and persists across restart
        s2_events = [
            seed,
            ["feed", "s2-r1", "/releases", server.encode({"day": 0, "ecosystem": "heron", "package": "libz", "version": "1.0"}), 201,
             server.encode({"release": {"day": 0, "ecosystem": "heron", "package": "libz", "version": "1.0"}})],
            ["scanner", "s2-sc1", "/deployments/d1/scans", server.encode({"day": 5, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}), 200,
             server.encode({"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 2, "windows": [1, 3], "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}], "last_scan_day": 5}})],
        ]
        s2_doc = {"events": s2_events, "checksum": server.digest(s2_events)}
        assert req("POST", "/_test/import", s2_doc)[0] == 204
        assert req("GET", "/summary?as_of=4", token="tok-ops")[0] == 422
        assert req("GET", "/exposures?as_of=4", token="tok-ops")[0] == 422
        assert req("GET", "/deployments/d1?as_of=4", token="tok-ops")[0] == 422
        assert req("GET", "/summary?as_of=5", token="tok-ops")[0] == 200

        # Reload from SQLite preserves min_as_of = 5
        store.reload()
        assert req("GET", "/summary?as_of=4", token="tok-ops")[0] == 422
        assert req("GET", "/summary?as_of=5", token="tok-ops")[0] == 200

        # Retry of Stage-2 request returns exact Stage-2 response (no requires field)
        st, res = req("POST", "/releases", {"day": 0, "ecosystem": "heron", "package": "libz", "version": "1.0"}, "tok-feed", "s2-r1")
        assert st == 201 and res == {"release": {"day": 0, "ecosystem": "heron", "package": "libz", "version": "1.0"}}
    finally:
        srv.shutdown()
        srv.server_close()
        store.db.close()
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(db_path + ext):
                os.remove(db_path + ext)


def test_dense_stage3_latency():
    f = domain.Fleet({
        "teams": [{"team_id": f"t{i}", "token": f"tok-{i}"} for i in range(20)],
        "deployments": [
            {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}", "criticality": (i % 5) + 1, "windows": [0, 1, 2, 3, 4, 5, 6]}
            for i in range(300)
        ],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
    })
    for p in range(30):
        eco = domain.ECOSYSTEMS[p % 4]
        for v in range(1, 11):
            ver = f"{v}.0.0" if eco in ("plain", "wren") else f"{v}.0" if eco == "heron" else f"{v}.0-1"
            reqs = []
            if p > 0 and p % 4 == (p - 1) % 4 and v >= 1:
                pass
            # Create intra-ecosystem chain: pkg p+4 requires pkg p
            if p >= 4:
                prev_eco = domain.ECOSYSTEMS[(p - 4) % 4]
                assert prev_eco == eco
                intro = "1.0.0" if eco in ("plain", "wren") else ("1.0" if eco == "heron" else "1.0-1")
                reqs = [{"package": f"pkg{p - 4}", "range": {"introduced": intro, "fixed": None}}]
            f.apply("releases", None, {"day": 0, "ecosystem": eco, "package": f"pkg{p}", "version": ver, "requires": reqs})
    pkgs = [
        {"ecosystem": domain.ECOSYSTEMS[p % 4], "package": f"pkg{p}",
         "version": "1.0.0" if domain.ECOSYSTEMS[p % 4] in ("plain", "wren") else ("1.0" if domain.ECOSYSTEMS[p % 4] == "heron" else "1.0-1")}
        for p in range(30)
    ]
    for i in range(300):
        f.apply("scans", f"d{i:03d}", {"day": 1, "packages": pkgs})
    for a in range(600):
        p = a % 30
        eco = domain.ECOSYSTEMS[p % 4]
        intro = "1.0.0" if eco in ("plain", "wren") else ("1.0" if eco == "heron" else "1.0-1")
        fixed = "5.0.0" if eco in ("plain", "wren") else ("5.0" if eco == "heron" else "5.0-1")
        f.apply("advisories", None, {
            "day": 2, "advisory_id": f"A{a:03d}", "ecosystem": eco, "package": f"pkg{p}",
            "ranges": [{"introduced": intro, "fixed": fixed}], "severity": (a % 100) + 1, "likelihood": 500,
        })
    f.day = 10
    t0 = time.perf_counter()
    s_cur = f.summary()
    t_sum_cur = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    s_past = f.summary(as_of=5)
    t_sum_past = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    st, res = f.apply("plans", None, {"day": 10, "slots": 50})
    t_plan = (time.perf_counter() - t0) * 1000
    assert st == 201 and s_cur["open_exposures"] == 180000 and s_past["open_exposures"] == 180000
    validate_plan_rules(10, 50, f, res["plan"]["upgrades"])
    print(f"dense3 summary_now={t_sum_cur:.1f}ms summary_past={t_sum_past:.1f}ms plan={t_plan:.1f}ms upgrades={len(res['plan']['upgrades'])}")
    assert t_sum_cur < 300 and t_sum_past < 300 and t_plan < 800


if __name__ == "__main__":
    test_requires_and_via()
    test_plans_spec_example_and_rule3_rule4()
    test_as_of_and_stage2_import_persistence()
    test_dense_stage3_latency()
    print("ALL STAGE 3 DEV TESTS PASSED")
