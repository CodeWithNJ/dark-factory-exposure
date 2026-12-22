import hashlib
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
import planner
import server


def assert_fail(fn, status, code):
    try:
        fn()
    except domain.Failure as e:
        assert e.response[0] == status and e.response[1]["error"]["code"] == code, f"got {e.response}"
    else:
        raise AssertionError(f"expected Failure({status}, {code})")


def test_versions():
    # plain
    assert domain.version_key("plain", "1.9.0") < domain.version_key("plain", "1.10.0")
    assert_fail(lambda: domain.version_key("plain", "1.01.0"), 422, "validation_failed")
    assert_fail(lambda: domain.version_key("plain", "1.2"), 422, "validation_failed")
    assert_fail(lambda: domain.version_key("plain", "1.2.1000000000"), 422, "validation_failed")

    # wren
    w = lambda v: domain.version_key("wren", v)
    assert w("1.4.0+exp.7") == w("1.4.0+other.99") == w("1.4.0")
    assert w("1.4.0-rc.2+a") == w("1.4.0-rc.2+b")
    assert w("1.4.0-alpha") < w("1.4.0-alpha.beta") < w("1.4.0-alpha.1") < w("1.4.0-beta")
    assert w("1.4.0-rc.1") < w("1.4.0-1") < w("1.4.0")
    assert w("1.4.0-01a") < w("1.4.0-1")
    assert_fail(lambda: w("1.4.0-01"), 422, "validation_failed")
    assert_fail(lambda: w("1.4.0-"), 422, "validation_failed")
    assert_fail(lambda: w("1.4.0+"), 422, "validation_failed")
    assert_fail(lambda: w("1.4.0-" + "a" * 60), 422, "validation_failed")

    # heron
    h = lambda v: domain.version_key("heron", v)
    assert h("2.0") == h("2.0.0") == h("0!2.0.0.0.0")
    assert h("2.0.dev0") < h("2.0a0") < h("2.0b0") < h("2.0rc0") < h("2.0") < h("2.0.post0")
    assert h("2.0.post3") < h("1!0.1")
    assert h("2.0rc2") < h("2.0rc10")
    assert_fail(lambda: h("2.0.a1"), 422, "validation_failed")
    assert_fail(lambda: h("2.0post1"), 422, "validation_failed")
    assert_fail(lambda: h("1.2.3.4.5.6"), 422, "validation_failed")
    assert_fail(lambda: h("01!2.0"), 422, "validation_failed")

    # crane
    c = lambda v: domain.version_key("crane", v)
    assert c("1.2") == c("0:1.2-0") == c("1.02-00")
    assert c("1a") == c("1a0")
    assert c("1.0~~") < c("1.0~") < c("1.0~rc1") < c("1.0") < c("1.0a") < c("1.0.") < c("1.0+")
    assert c("1.0.1") < c("1.0+a")
    assert c("1.0-0~") < c("1.0")
    assert c("0") < c("0.1")
    assert c("0~") < c("0")
    assert c("1.2-1") < c("1.2-2") < c("1.2-10")
    assert c("0:99.0") < c("1:0.1")
    assert c("1.0A") < c("1.0a") < c("1.0.")
    assert_fail(lambda: c("a1.0"), 422, "validation_failed")
    assert_fail(lambda: c("1.0-"), 422, "validation_failed")
    assert_fail(lambda: c("1." + "1" * 10), 422, "validation_failed")
    assert_fail(lambda: c("1.0-1-2"), 422, "validation_failed")


def validate_plan_rules(day, slots, fleet, upgrades):
    frozen = {d for d, spans in fleet.freezes.items() if any(lo <= day <= hi for lo, hi in spans)}
    seen_dp = set()
    slot_keys = set()
    plain_count = 0
    for u in upgrades:
        d, eco, p, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        assert d not in frozen
        assert day % 7 in fleet.deployments[d]["windows"]
        assert (eco, p) in fleet.inventory[d]
        assert v in fleet.releases[(eco, p)]
        assert (eco, p, v) not in fleet.yanked
        assert domain.version_key(eco, v) > domain.version_key(eco, fleet.inventory[d][(eco, p)])
        assert (d, eco, p) not in seen_dp
        seen_dp.add((d, eco, p))
        if eco == "plain":
            plain_count += 1
        else:
            slot_keys.add((eco, p, domain.version_key(eco, v)))
    used_slots = plain_count + len(slot_keys)
    assert used_slots <= slots
    if used_slots < slots:
        # Rule 4: no further upgrade allowed by 3 would close an open exposure
        for e in fleet.exposures(day):
            d, eco, p, a = e["deployment_id"], e["ecosystem"], e["package"], e["advisory_id"]
            if d in frozen or day % 7 not in fleet.deployments[d]["windows"] or (d, eco, p) in seen_dp:
                continue
            cur_vk = domain.version_key(eco, e["version"])
            for v in fleet.releases.get((eco, p), ()):
                if (eco, p, v) not in fleet.yanked and domain.version_key(eco, v) > cur_vk:
                    assert domain.affected(fleet.advisories[a], v), f"missed closing upgrade {(d, eco, p, v)}"


def test_http_and_stage1_migration():
    db_fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(db_fd)
    os.environ["DB"] = db_path
    try:
        store = server.Store()
        server.store = store
        srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"

        def req(method, path, body=None, token=None, key=None):
            headers = {}
            data = None
            if token is not None:
                headers["Authorization"] = f"Bearer {token}"
            if key is not None:
                headers["Idempotency-Key"] = key
            if body is not None:
                data = json.dumps(body).encode()
                headers["Content-Type"] = "application/json"
            r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(r) as resp:
                    raw = resp.read().decode()
                    return resp.status, (json.loads(raw) if raw and resp.headers.get("Content-Type", "").startswith("application/json") else raw)
            except urllib.error.HTTPError as e:
                raw = e.read().decode()
                return e.code, (json.loads(raw) if raw else "")

        # Dashboard without auth
        st, html = req("GET", "/dashboard")
        assert st == 200 and 'data-testid="dashboard-token"' in html
        assert "http://" not in html and "https://" not in html

        # Reset
        seed = {
            "teams": [{"team_id": "t1", "token": "tok-t1"}, {"team_id": "t2", "token": "tok-t2"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d2", "team_id": "t2", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]},
            ],
            "feed_token": "tok-feed",
            "scanner_token": "tok-scan",
            "ops_token": "tok-ops",
        }
        st, _ = req("POST", "/_test/reset", seed)
        assert st == 204

        # Releases across ecosystems & version equivalence
        st, res = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}, "tok-feed", "r1")
        assert st == 201 and res["release"]["ecosystem"] == "heron"
        st, res = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 1}, "tok-feed", "r2")
        assert st == 409 and res["error"]["code"] == "already_released"
        st, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 1}, "tok-feed", "r3")
        assert st == 201
        st, _ = req("POST", "/releases", {"ecosystem": "heron", "package": "libz", "version": "2.2", "day": 1}, "tok-feed", "r4")
        assert st == 201
        st, _ = req("POST", "/releases", {"ecosystem": "crane", "package": "libz", "version": "1.0~rc1", "day": 1}, "tok-feed", "r5")
        assert st == 201
        st, _ = req("POST", "/releases", {"ecosystem": "crane", "package": "libz", "version": "1.0", "day": 1}, "tok-feed", "r6")
        assert st == 201
        st, _ = req("POST", "/releases", {"package": "openssl", "version": "1.0.0", "day": 1}, "tok-feed", "r7")
        assert st == 201

        # Scan with equivalent version text "2.0.0" + both heron and crane libz on same deployment
        st, res = req("POST", "/deployments/d1/scans", {
            "day": 2,
            "packages": [
                {"ecosystem": "heron", "package": "libz", "version": "2.0.0"},
                {"ecosystem": "crane", "package": "libz", "version": "1.0~rc1"},
                {"package": "openssl", "version": "1.0.0"},
            ]
        }, "tok-scan", "s1")
        assert st == 200
        assert [ (p["ecosystem"], p["package"], p["version"]) for p in res["deployment"]["packages"] ] == [
            ("crane", "libz", "1.0~rc1"),
            ("heron", "libz", "2.0.0"),
            ("plain", "openssl", "1.0.0"),
        ]
        st, _ = req("POST", "/deployments/d2/scans", {
            "day": 2,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}]
        }, "tok-scan", "s2")
        assert st == 200
        st, _ = req("POST", "/deployments/d3/scans", {
            "day": 2,
            "packages": [{"ecosystem": "heron", "package": "libz", "version": "2.0"}]
        }, "tok-scan", "s3")
        assert st == 200

        # Advisories
        st, _ = req("POST", "/advisories", {
            "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "2.1"}],
            "severity": 80, "likelihood": 500, "day": 2
        }, "tok-feed", "a1")
        assert st == 201

        # Yank 2.1 using equivalent text "2.1.0" -> returns released text "2.1"
        st, res = req("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.1.0", "day": 3}, "tok-feed", "y1")
        assert st == 200 and res == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 3}}
        st, res = req("POST", "/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 3}, "tok-feed", "y2")
        assert st == 409 and res["error"]["code"] == "already_yanked"

        # Freeze d3 on days 4..6 by t1, and check t1 cannot freeze d2 (404)
        st, res = req("POST", "/freezes", {"deployment_id": "d2", "from": 4, "until": 6, "day": 3}, "tok-t1", "f-bad")
        assert st == 404
        st, res = req("POST", "/freezes", {"deployment_id": "d3", "from": 4, "until": 6, "day": 3}, "tok-t1", "f1")
        assert st == 201

        # Plan on day 4 with slots=1: d1 and d2 both share 1 slot for heron libz -> 2.2! d3 is frozen!
        st, res = req("POST", "/plans", {"day": 4, "slots": 1}, "tok-ops", "p1")
        assert st == 201
        ups = res["plan"]["upgrades"]
        assert len(ups) == 2 and all(u["version"] == "2.2" for u in ups)
        assert {u["deployment_id"] for u in ups} == {"d1", "d2"}
        with store.lock:
            validate_plan_rules(4, 1, store.fleet, ups)

        # GET /exposures ecosystem filter
        st, res = req("GET", "/exposures?ecosystem=heron", token="tok-ops")
        assert st == 200 and len(res["exposures"]) == 3
        st, res = req("GET", "/exposures?ecosystem=crane", token="tok-ops")
        assert st == 200 and len(res["exposures"]) == 0
        st, res = req("GET", "/exposures?ecosystem=bogus", token="tok-ops")
        assert st == 422

        # Stage-1 export compatibility test
        s1_events = [
            seed,
            ["feed", "s1-r1", "/releases", server.encode({"day": 0, "package": "libz", "version": "1.0.0"}), 201,
             server.encode({"release": {"day": 0, "package": "libz", "version": "1.0.0"}})],
            ["feed", "s1-r2", "/releases", server.encode({"day": 0, "package": "libz", "version": "1.2.0"}), 201,
             server.encode({"release": {"day": 0, "package": "libz", "version": "1.2.0"}})],
            ["feed", "s1-a1", "/advisories", server.encode({
                "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 75, "likelihood": 100, "day": 1
            }), 201, server.encode({
                "advisory": {"advisory_id": "A1", "package": "libz",
                             "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                             "severity": 75, "likelihood": 100, "published_day": 1, "exploited_day": None}
            })],
            ["scanner", "s1-sc1", "/deployments/d1/scans", server.encode({
                "day": 2, "packages": [{"package": "libz", "version": "1.0.0"}]
            }), 200, server.encode({
                "deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 5,
                               "windows": [0,1,2,3,4,5,6], "packages": [{"package": "libz", "version": "1.0.0"}],
                               "last_scan_day": 2}
            })],
        ]
        s1_export = {"events": s1_events, "checksum": server.digest(s1_events)}
        st, _ = req("POST", "/_test/import", s1_export)
        assert st == 204
        # Retrying Stage-1 request repeats exact Stage-1 response (without ecosystem)
        st, res = req("POST", "/releases", {"day": 0, "package": "libz", "version": "1.0.0"}, "tok-feed", "s1-r1")
        assert st == 201 and res == {"release": {"day": 0, "package": "libz", "version": "1.0.0"}}
        # Stage-2 GET returns ecosystem: "plain"
        st, res = req("GET", "/deployments/d1", token="tok-ops")
        assert st == 200 and res["deployment"]["packages"] == [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
        st, res = req("GET", "/exposures", token="tok-ops")
        assert st == 200 and res["exposures"][0]["ecosystem"] == "plain"

        srv.shutdown()
        srv.server_close()
        store.db.close()
    finally:
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(db_path + ext):
                os.remove(db_path + ext)


def test_dense_performance():
    f = domain.Fleet({
        "teams": [{"team_id": f"t{i}", "token": f"tok-{i}"} for i in range(20)],
        "deployments": [
            {"deployment_id": f"d{i:03d}", "team_id": f"t{i % 20}", "criticality": (i % 5) + 1, "windows": [0,1,2,3,4,5,6]}
            for i in range(300)
        ],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
    })
    for p in range(30):
        eco = domain.ECOSYSTEMS[p % 4]
        for v in range(1, 11):
            ver = f"{v}.0.0" if eco in ("plain", "wren") else f"{v}.0" if eco == "heron" else f"{v}.0-1"
            f.apply("releases", None, {"day": 0, "ecosystem": eco, "package": f"pkg{p}", "version": ver})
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
    s = f.summary()
    t_sum = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    st, res = f.apply("plans", None, {"day": 10, "slots": 50})
    t_plan = (time.perf_counter() - t0) * 1000
    assert st == 201 and s["open_exposures"] == 180000
    validate_plan_rules(10, 50, f, res["plan"]["upgrades"])
    print(f"dense 180k summary={t_sum:.1f}ms plan={t_plan:.1f}ms upgrades={len(res['plan']['upgrades'])}")
    assert t_sum < 400 and t_plan < 600


if __name__ == "__main__":
    test_versions()
    test_http_and_stage1_migration()
    test_dense_performance()
    print("ALL DEV TESTS PASSED")