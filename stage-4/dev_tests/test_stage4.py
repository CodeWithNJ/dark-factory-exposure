import json
import os
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import domain
import server


def seed_body():
    return {
        "teams": [
            {"team_id": "t1", "token": "tok-t1"},
            {"team_id": "t2", "token": "tok-t2"},
        ],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": "tok-feed",
        "scanner_token": "tok-scan",
        "ops_token": "tok-ops",
    }


def start_test_server():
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
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if key is not None:
            headers["Idempotency-Key"] = key
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(r) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8")
            return e.code, (json.loads(raw) if raw else None)

    def stop():
        srv.shutdown()
        srv.server_close()
        store.db.close()
        for ext in ("", "-wal", "-shm"):
            if os.path.exists(db_path + ext):
                try:
                    os.remove(db_path + ext)
                except PermissionError:
                    pass

    return req, store, db_path, stop


def test_amendments_withdrawals_and_exploited_since():
    req, _, _, stop = start_test_server()
    try:
        assert req("POST", "/_test/reset", seed_body())[0] == 204

        # Releases in heron
        assert req("POST", "/releases", {"day": 0, "ecosystem": "heron", "package": "libz", "version": "1.0"}, "tok-feed", "r1")[0] == 201
        assert req("POST", "/releases", {"day": 0, "ecosystem": "heron", "package": "libz", "version": "1.2"}, "tok-feed", "r2")[0] == 201
        assert req("POST", "/releases", {"day": 0, "ecosystem": "heron", "package": "libz", "version": "1.4"}, "tok-feed", "r3")[0] == 201

        # Scan d1=1.0, d2=1.2 on day 2
        assert req("POST", "/deployments/d1/scans", {"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "tok-scan", "s1")[0] == 200
        assert req("POST", "/deployments/d2/scans", {"day": 2, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.2"}]}, "tok-scan", "s2")[0] == 200

        # Publish A1 on day 3 with severity=50 (+90 days), range [1.0, 1.2)
        st, res = req("POST", "/advisories", {
            "day": 3, "advisory_id": "A1", "ecosystem": "heron", "package": "libz",
            "ranges": [{"introduced": "1.0", "fixed": "1.2"}],
            "severity": 50, "likelihood": 200,
        }, "tok-feed", "a1")
        assert st == 201
        assert res["advisory"]["amended_day"] is None
        assert res["advisory"]["withdrawn_day"] is None

        # Only d1 is exposed (opened_day=3, fix_by=3+90=93)
        st, ex = req("GET", "/exposures", token="tok-ops")
        assert st == 200 and len(ex["exposures"]) == 1
        assert ex["exposures"][0]["deployment_id"] == "d1"
        assert ex["exposures"][0]["fix_by"] == 93
        assert ex["exposures"][0]["accepted_until"] is None

        # Validation & auth checks on amendments
        assert req("POST", "/advisories/A1/amendments", {"day": 4, "severity": 80}, "tok-ops", "am-bad1")[0] == 403
        assert req("POST", "/advisories/UNKNOWN/amendments", {"day": 4}, "tok-feed", "am-bad2")[0] == 404
        assert req("POST", "/advisories/A1/amendments", {"day": 4}, "tok-feed", "am-bad3")[0] == 422
        assert req("POST", "/advisories/A1/amendments", {"day": 4, "ranges": [{"introduced": "1.0.0-bad", "fixed": None}]}, "tok-feed", "am-bad4")[0] == 422
        assert req("POST", "/advisories/A1/amendments", {"day": 2, "severity": 80}, "tok-feed", "am-stale")[0] == 409

        # Amend A1 on day 12: widen range to [1.0, 1.4), severity=85 (+30 days)
        st, res = req("POST", "/advisories/A1/amendments", {
            "day": 12,
            "ranges": [{"introduced": "1.0", "fixed": "1.4"}],
            "severity": 85,
        }, "tok-feed", "am1")
        assert st == 200
        assert res["advisory"]["amended_day"] == 12
        assert res["advisory"]["withdrawn_day"] is None
        assert res["advisory"]["severity"] == 85

        # Idempotent replay
        st2, res2 = req("POST", "/advisories/A1/amendments", {
            "day": 12,
            "ranges": [{"introduced": "1.0", "fixed": "1.4"}],
            "severity": 85,
        }, "tok-feed", "am1")
        assert st2 == 200 and res2 == res

        # Now d1 has opened_day=3, fix_by=3+30=33; d2 has opened_day=12, fix_by=12+30=42!
        st, ex = req("GET", "/exposures", token="tok-ops")
        assert st == 200 and len(ex["exposures"]) == 2
        assert ex["exposures"][0]["deployment_id"] == "d1" and ex["exposures"][0]["opened_day"] == 3 and ex["exposures"][0]["fix_by"] == 33
        assert ex["exposures"][1]["deployment_id"] == "d2" and ex["exposures"][1]["opened_day"] == 12 and ex["exposures"][1]["fix_by"] == 42

        # Reading as_of=10 shows only d1 with fix_by=3+90=93!
        st, ex10 = req("GET", "/exposures?as_of=10", token="tok-ops")
        assert st == 200 and len(ex10["exposures"]) == 1
        assert ex10["exposures"][0]["deployment_id"] == "d1" and ex10["exposures"][0]["fix_by"] == 93

        # Exploited with invalid/early since
        assert req("POST", "/advisories/A1/exploited", {"day": 15, "since": 16}, "tok-feed", "ex-bad1")[0] == 422
        assert req("POST", "/advisories/A1/exploited", {"day": 15, "since": -1}, "tok-feed", "ex-bad2")[0] == 422
        st, err = req("POST", "/advisories/A1/exploited", {"day": 15, "since": 2}, "tok-feed", "ex-early")
        assert st == 409 and err["error"]["code"] == "before_publication"

        # Valid exploited since=10 on day 15
        st, res = req("POST", "/advisories/A1/exploited", {"day": 15, "since": 10}, "tok-feed", "ex1")
        assert st == 200 and res["advisory"]["exploited_day"] == 10

        # Check as_of=9 vs as_of=10 without known vs with known=14!
        assert req("GET", "/exposures?as_of=9", token="tok-ops")[1]["exposures"][0]["exploited"] is False
        assert req("GET", "/exposures?as_of=10", token="tok-ops")[1]["exposures"][0]["exploited"] is True
        assert req("GET", "/exposures?as_of=10&known=14", token="tok-ops")[1]["exposures"][0]["exploited"] is False
        assert req("GET", "/exposures?as_of=10&known=15", token="tok-ops")[1]["exposures"][0]["exploited"] is True

        # Check summary risk at as_of=10, known=14 vs known=15:
        # d1 crit=4, on day 10 sev=50. known=14 -> not exploited -> 4*50=200. known=15 -> exploited -> 2000.
        assert req("GET", "/summary?as_of=10&known=14", token="tok-ops")[1]["risk"] == 200
        assert req("GET", "/summary?as_of=10&known=15", token="tok-ops")[1]["risk"] == 2000

        # Withdrawal on day 20
        st, res = req("POST", "/advisories/A1/withdrawal", {"day": 20}, "tok-feed", "wd1")
        assert st == 200 and res["advisory"]["withdrawn_day"] == 20 and res["advisory"]["amended_day"] == 12
        assert req("GET", "/exposures", token="tok-ops")[1]["exposures"] == []
        assert len(req("GET", "/exposures?as_of=19", token="tok-ops")[1]["exposures"]) == 2
        assert req("GET", "/exposures?as_of=20", token="tok-ops")[1]["exposures"] == []

        # Amending, withdrawing, or flagging withdrawn advisory -> 409 withdrawn
        for p, b, k in [
            ("/advisories/A1/amendments", {"day": 21, "severity": 10}, "w-am"),
            ("/advisories/A1/withdrawal", {"day": 21}, "w-wd"),
            ("/advisories/A1/exploited", {"day": 21}, "w-ex"),
        ]:
            st, err = req("POST", p, b, "tok-feed", k)
            assert st == 409 and err["error"]["code"] == "withdrawn"
    finally:
        stop()


def test_late_scans_known_and_acceptances():
    req, _, _, stop = start_test_server()
    try:
        assert req("POST", "/_test/reset", seed_body())[0] == 204
        assert req("POST", "/releases", {"day": 0, "package": "libz", "version": "1.0.0"}, "tok-feed", "r1")[0] == 201
        assert req("POST", "/releases", {"day": 0, "package": "libz", "version": "1.2.0"}, "tok-feed", "r2")[0] == 201
        assert req("POST", "/advisories", {
            "day": 2, "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 90, "likelihood": 500,
        }, "tok-feed", "a1")[0] == 201

        # Day 5: d1 scans 1.0.0 (exposed, opened_day=5, fix_by=12)
        assert req("POST", "/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "1.0.0"}]}, "tok-scan", "s1")[0] == 200
        # Day 15: d1 scans 1.0.0 (another pkg or same, last_scan_day=15)
        assert req("POST", "/deployments/d1/scans", {"day": 15, "packages": [{"package": "libz", "version": "1.0.0"}]}, "tok-scan", "s2")[0] == 200
        # Day 20: release advances max_day to 20
        assert req("POST", "/releases", {"day": 20, "package": "libz", "version": "1.3.0"}, "tok-feed", "r3")[0] == 201

        # Query summary at as_of=10 (cached!) before late scan arrives
        assert req("GET", "/summary?as_of=10", token="tok-ops")[1]["open_exposures"] == 1

        # Late scan: day=5 (20 - 15) is stale_time; day=6 (20 - 14) succeeds!
        st, err = req("POST", "/deployments/d1/scans", {"day": 5, "packages": [{"package": "libz", "version": "1.2.0"}]}, "tok-scan", "s-stale")
        assert st == 409 and err["error"]["code"] == "stale_time"

        # Late scan on day 8 saying d1 ran safe 1.2.0 on day 8 (until day 15 scan!)
        st, res = req("POST", "/deployments/d1/scans", {"day": 8, "packages": [{"package": "libz", "version": "1.2.0"}]}, "tok-scan", "s-late")
        assert st == 200
        # Current deployment still has last_scan_day=15 and version 1.0.0!
        assert res["deployment"]["last_scan_day"] == 15
        assert res["deployment"]["packages"][0]["version"] == "1.0.0"

        # Current exposure reopened on day 15! fix_by = 15 + 7 = 22
        ex_now = req("GET", "/exposures", token="tok-ops")[1]["exposures"]
        assert len(ex_now) == 1 and ex_now[0]["opened_day"] == 15 and ex_now[0]["fix_by"] == 22

        # as_of=10 without known (or known=20): NOT exposed! Cache must be invalidated!
        assert req("GET", "/summary?as_of=10", token="tok-ops")[1]["open_exposures"] == 0
        assert req("GET", "/exposures?as_of=10", token="tok-ops")[1]["exposures"] == []
        assert req("GET", "/deployments/d1?as_of=10", token="tok-ops")[1]["deployment"]["last_scan_day"] == 8
        assert req("GET", "/deployments/d1?as_of=10", token="tok-ops")[1]["deployment"]["packages"][0]["version"] == "1.2.0"

        # as_of=10 with known=19 (before the day=20 request & late scan!): STILL exposed with opened_day=5!
        ex_k19 = req("GET", "/exposures?as_of=10&known=19", token="tok-ops")[1]["exposures"]
        assert len(ex_k19) == 1 and ex_k19[0]["opened_day"] == 5
        assert req("GET", "/summary?as_of=10&known=19", token="tok-ops")[1]["open_exposures"] == 1

        # known validation checks
        assert req("GET", "/exposures?known=10", token="tok-ops")[0] == 422
        assert req("GET", "/summary?known=10", token="tok-ops")[0] == 422
        assert req("GET", "/exposures?as_of=10&known=9", token="tok-ops")[0] == 422
        assert req("GET", "/exposures?as_of=10&known=21", token="tok-ops")[0] == 422
        assert req("GET", "/deployments/d1?as_of=10&known=15", token="tok-ops")[0] == 422

        # Acceptances: t2 cannot accept d1 (404); t1 can accept d1; d2 has no exposure (409 not_exposed)
        assert req("POST", "/acceptances", {"day": 20, "deployment_id": "d1", "advisory_id": "A1", "until": 25}, "tok-t2", "acc-other")[0] == 404
        st, err = req("POST", "/acceptances", {"day": 20, "deployment_id": "d2", "advisory_id": "A1", "until": 25}, "tok-t2", "acc-none")
        assert st == 409 and err["error"]["code"] == "not_exposed"
        assert req("POST", "/acceptances", {"day": 20, "deployment_id": "d1", "advisory_id": "A1", "until": 19}, "tok-t1", "acc-bad")[0] == 422

        st, acc = req("POST", "/acceptances", {"day": 20, "deployment_id": "d1", "advisory_id": "A1", "until": 25}, "tok-t1", "acc1")
        assert st == 201 and acc == {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 20, "until": 25}}

        # Advance to day 23 (past fix_by=22, within acceptance until=25): accepted_until=25, overdue=False, risk=0!
        assert req("POST", "/releases", {"day": 23, "package": "libz", "version": "1.4.0"}, "tok-feed", "r4")[0] == 201
        ex23 = req("GET", "/exposures", token="tok-ops")[1]["exposures"][0]
        assert ex23["accepted_until"] == 25 and ex23["overdue"] is False
        sum23 = req("GET", "/summary", token="tok-ops")[1]
        assert sum23["open_exposures"] == 1 and sum23["overdue"] == 0 and sum23["risk"] == 0

        # Reference policy leaves accepted exposure off -> 0 upgrades; live policy may pre-patch before expiry
        f_snap = server.store.fleet
        ref_up = domain.reference(23, 5, f_snap.deployments, f_snap.releases, f_snap.advisories,
                                  list(f_snap.exposures(23)), set(f_snap.yanked), set(), domain.version_key, f_snap.release_reqs)
        assert ref_up == []
        st, pl = req("POST", "/plans", {"day": 23, "slots": 5}, "tok-ops", "p23")
        assert st == 201 and len(pl["plan"]["upgrades"]) <= 1

        # Higher acceptance until=27 merges correctly -> accepted_until=27
        assert req("POST", "/acceptances", {"day": 23, "deployment_id": "d1", "advisory_id": "A1", "until": 24}, "tok-ops", "acc2")[0] == 201
        assert req("GET", "/exposures", token="tok-ops")[1]["exposures"][0]["accepted_until"] == 25

        # Advance to day 26 (past until=25): accepted_until=null, overdue=True, risk>0, plan upgrades!
        assert req("POST", "/releases", {"day": 26, "package": "libz", "version": "1.5.0"}, "tok-feed", "r5")[0] == 201
        ex26 = req("GET", "/exposures", token="tok-ops")[1]["exposures"][0]
        assert ex26["accepted_until"] is None and ex26["overdue"] is True
        sum26 = req("GET", "/summary", token="tok-ops")[1]
        assert sum26["overdue"] == 1 and sum26["risk"] == 4 * 90 * 5
        st, pl26 = req("POST", "/plans", {"day": 26, "slots": 5}, "tok-ops", "p26")
        assert st == 201 and len(pl26["plan"]["upgrades"]) == 1
        assert pl26["plan"]["upgrades"][0]["version"] == "1.2.0"

        # Export / import roundtrip preserves everything
        st, exp_doc = req("GET", "/_test/export")
        assert st == 200 and exp_doc["stage"] == 4
        assert req("POST", "/_test/reset", seed_body())[0] == 204
        assert req("POST", "/_test/import", exp_doc)[0] == 204
        assert req("GET", "/summary", token="tok-ops")[1] == sum26
        assert req("GET", "/exposures?as_of=10&known=19", token="tok-ops")[1]["exposures"][0]["opened_day"] == 5
    finally:
        stop()


def test_stage3_import_restrictions():
    req, _, _, stop = start_test_server()
    try:
        s3_events = [
            seed_body(),
            ["feed", "s3-r1", "/releases", server.encode({"day": 0, "package": "libz", "version": "1.0.0"}),
             201, server.encode({"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0, "requires": []}})],
            ["feed", "s3-a1", "/advisories", server.encode({
                "day": 2, "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                "severity": 70, "likelihood": 100,
            }), 201, server.encode({
                "advisory": {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                             "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                             "severity": 70, "likelihood": 100, "published_day": 2, "exploited_day": None}
            })],
            ["scanner", "s3-sc1", "/deployments/d1/scans", server.encode({"day": 10, "packages": [{"package": "libz", "version": "1.0.0"}]}),
             200, server.encode({
                 "deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 4, "windows": [0,1,2,3,4,5,6],
                                "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}], "last_scan_day": 10}
             })],
        ]
        min_as_of = 0
        s3_doc = {"events": s3_events, "min_as_of": min_as_of, "stage": 3,
                  "checksum": server.digest([s3_events, min_as_of, 3])}
        assert req("POST", "/_test/import", s3_doc)[0] == 204

        # Replay of Stage-3 advisory request repeats exact Stage-3 response (without amended_day/withdrawn_day)
        st, rep = req("POST", "/advisories", {
            "day": 2, "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 70, "likelihood": 100,
        }, "tok-feed", "s3-a1")
        assert st == 201 and "amended_day" not in rep["advisory"]

        # GET /advisories/A1 has amended_day=null, withdrawn_day=null
        st, adv = req("GET", "/advisories/A1", token="tok-ops")
        assert st == 200 and adv["advisory"]["amended_day"] is None and adv["advisory"]["withdrawn_day"] is None

        # Scan dated < 10 (imported max day) is 409 stale_time!
        st, err = req("POST", "/deployments/d1/scans", {"day": 9, "packages": []}, "tok-scan", "s4-early")
        assert st == 409 and err["error"]["code"] == "stale_time"

        # known < 10 is 422 validation_failed, while as_of=5 (without known) succeeds!
        assert req("GET", "/summary?as_of=5", token="tok-ops")[0] == 200
        assert req("GET", "/summary?as_of=5&known=9", token="tok-ops")[0] == 422
        assert req("GET", "/exposures?as_of=5&known=9", token="tok-ops")[0] == 422
        assert req("GET", "/summary?as_of=5&known=10", token="tok-ops")[0] == 200
    finally:
        stop()


if __name__ == "__main__":
    test_amendments_withdrawals_and_exploited_since()
    test_late_scans_known_and_acceptances()
    test_stage3_import_restrictions()
    print("ALL STAGE 4 DEV TESTS PASSED")
