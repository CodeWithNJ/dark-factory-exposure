import hashlib
import json
import os
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import islice
from urllib.parse import parse_qs, unquote, urlsplit

from domain import ECOSYSTEMS, Fleet, Failure, ID, check, fields, validate

_DASHBOARD_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
with open(_DASHBOARD_PATH, "r", encoding="utf-8") as _f:
    _DASHBOARD_HTML = _f.read()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs))
    return obj


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def restore(events, min_as_of=0, min_scan_day=0, min_known_day=0):
    fleet = Fleet()
    for i, event in enumerate(events):
        if i == 0:
            check(type(event) is dict)
            fleet = Fleet(event)
            continue
        check(type(event) is list and len(event) == 6)
        caller, key, path, body, status, response = event
        check(type(caller) is str and type(key) is str and type(path) is str
              and type(body) is str and type(status) is int and type(response) is str)
        if status in (200, 201):
            parts = path.split("/")
            op = parts[-1]
            ident = parts[2] if len(parts) > 2 else None
            b = decode(body)
            adv_eco = fleet.advisories[ident]["ecosystem"] if op == "amendments" else None
            validate(op, b, adv_eco=adv_eco)
            fleet.apply(op, ident, b, decode(response) if op == "plans" else None, caller=caller)
        fleet.replies[caller, key] = path, body, status, response
    if min_scan_day is None:
        fleet.min_scan_day = fleet.day
        fleet.min_known_day = fleet.day
    else:
        check(type(min_scan_day) is int and 0 <= min_scan_day <= fleet.day)
        check(type(min_known_day) is int and 0 <= min_known_day <= fleet.day)
        fleet.min_scan_day = min_scan_day
        fleet.min_known_day = min_known_day
    if min_as_of is None:
        fleet.min_as_of = fleet.day
    else:
        check(type(min_as_of) is int and 0 <= min_as_of <= fleet.day)
        fleet.min_as_of = min_as_of
    return fleet


def digest(obj):
    return hashlib.sha256(encode(obj).encode()).hexdigest()


def parse_as_of(q, f):
    if "as_of" not in q:
        return None
    val_s = q["as_of"][0]
    check(re.fullmatch(r"[0-9]+", val_s))
    val = int(val_s)
    check(f.min_as_of <= val <= f.day)
    return val


def parse_known(q, f, as_of):
    if "known" not in q:
        return None
    check(as_of is not None)
    val_s = q["known"][0]
    check(re.fullmatch(r"[0-9]+", val_s))
    val = int(val_s)
    check(max(as_of, f.min_known_day) <= val <= f.day)
    return val


class Store:
    def __init__(self):
        self.lock = threading.Lock()
        self.db = sqlite3.connect(os.environ.get("DB", "exposure.db"), check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events(data TEXT)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)")
        self.reload()

    def events(self):
        return [decode(row[0]) for row in self.db.execute("SELECT data FROM events ORDER BY rowid")]

    def _meta_int(self, key, default=0):
        row = self.db.execute("SELECT v FROM meta WHERE k = ?", (key,)).fetchone()
        return int(row[0]) if row is not None else default

    def reload(self):
        self.fleet = restore(
            self.events(),
            self._meta_int("min_as_of", 0),
            self._meta_int("min_scan_day", 0),
            self._meta_int("min_known_day", 0),
        )

    def transfer(self, path, raw):
        if path == "/_test/export":
            events = self.events()
            f = self.fleet
            return 200, encode(dict(
                events=events,
                min_as_of=f.min_as_of,
                min_scan_day=f.min_scan_day,
                min_known_day=f.min_known_day,
                stage=4,
                checksum=digest([events, f.min_as_of, f.min_scan_day, f.min_known_day, 4]),
            ))
        body = decode(raw)
        if path == "/_test/reset":
            check(type(body) is dict)
            events = [body]
            min_as_of = 0
            min_scan_day = 0
            min_known_day = 0
        else:
            check(type(body) is dict)
            if body.keys() == {"events", "checksum", "stage", "min_as_of", "min_scan_day", "min_known_day"}:
                check(body["stage"] == 4)
                events = body["events"]
                min_as_of = body["min_as_of"]
                min_scan_day = body["min_scan_day"]
                min_known_day = body["min_known_day"]
                check(type(events) is list and type(min_as_of) is int and min_as_of >= 0)
                check(type(min_scan_day) is int and min_scan_day >= 0)
                check(type(min_known_day) is int and min_known_day >= 0)
                check(digest([events, min_as_of, min_scan_day, min_known_day, 4]) == body["checksum"])
            elif body.keys() == {"events", "checksum", "stage", "min_as_of"}:
                check(body["stage"] == 3)
                events = body["events"]
                min_as_of = body["min_as_of"]
                check(type(events) is list and type(min_as_of) is int and min_as_of >= 0)
                check(digest([events, min_as_of, 3]) == body["checksum"])
                min_scan_day = None
                min_known_day = None
            elif body.keys() == {"events", "checksum"}:
                events = body["events"]
                check(type(events) is list and digest(events) == body["checksum"])
                min_as_of = None
                min_scan_day = None
                min_known_day = None
            else:
                raise Failure(422, "validation_failed")
        try:
            fresh = restore(events, min_as_of, min_scan_day, min_known_day)
        except Exception:
            raise Failure(422, "validation_failed")
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.executemany("INSERT INTO events VALUES (?)", ((encode(e),) for e in events))
            self.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('min_as_of', ?)",
                            (str(fresh.min_as_of),))
            self.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('min_scan_day', ?)",
                            (str(fresh.min_scan_day),))
            self.db.execute("INSERT OR REPLACE INTO meta(k, v) VALUES ('min_known_day', ?)",
                            (str(fresh.min_known_day),))
        self.fleet = fresh
        return 204, ""

    def dispatch(self, method, url, auth, key, raw):
        path = unquote(url.path)
        if (method, path) in (("GET", "/_test/export"), ("POST", "/_test/reset"),
                              ("POST", "/_test/import")):
            return self.transfer(path, raw)
        f = self.fleet
        caller = f.tokens.get(auth[7:]) if auth.startswith("Bearer ") else None
        check(caller, 401, "unauthenticated")
        role = caller.split("/")[0]
        match = re.fullmatch(
            r"/(deployments|advisories)/([^/]+)(?:/(scans|changes|exploited|amendments|withdrawal))?",
            path,
        )
        ident = None
        if match:
            kind, ident, action = match.groups()
            check(
                action is None
                or (kind == "deployments" and action in ("scans", "changes"))
                or (kind == "advisories" and action in ("exploited", "amendments", "withdrawal")),
                404,
                "not_found",
            )
            op = action or kind
            check(method == ("POST" if action else "GET"), 404, "not_found")
        else:
            op = path[1:]
            check(op in (("summary", "exposures") if method == "GET" else
                         ("plans", "tokens", "releases", "yanks", "freezes", "acceptances", "advisories")),
                  404, "not_found")
        if method == "GET":
            allowed = ("ops", "team") if op in ("deployments", "exposures") else ("ops",)
        else:
            allowed = {
                "exploited": ("feed",),
                "amendments": ("feed",),
                "withdrawal": ("feed",),
                "advisories": ("feed",),
                "releases": ("feed",),
                "yanks": ("feed",),
                "scans": ("scanner",),
                "freezes": ("ops", "team"),
                "acceptances": ("ops", "team"),
            }.get(op, ("ops",))
        check(role in allowed, 403, "forbidden")

        def visible(d):
            dep = f.deployments.get(d)
            check(dep and (role != "team" or caller == "team/" + dep["team_id"]), 404, "not_found")

        if ident is not None:
            if kind == "deployments":
                visible(ident)
            else:
                check(ident in f.advisories, 404, "not_found")
        if method == "GET":
            if op == "deployments":
                q = parse_qs(url.query, keep_blank_values=True)
                check(all(len(v) == 1 for v in q.values()))
                check(set(q) <= {"as_of"})
                as_of = parse_as_of(q, f)
                return 200, encode({"deployment": f.deployment_at(ident, as_of)})
            if op == "advisories":
                return 200, encode({"advisory": f.advisories[ident]})
            if op == "summary":
                q = parse_qs(url.query, keep_blank_values=True)
                check(all(len(v) == 1 for v in q.values()))
                check(set(q) <= {"as_of", "known"})
                as_of = parse_as_of(q, f)
                known = parse_known(q, f, as_of)
                return 200, encode(f.summary(as_of, known))
            q = parse_qs(url.query, keep_blank_values=True)
            check(all(len(v) == 1 for v in q.values()))
            check(set(q) <= {"deployment_id", "ecosystem", "limit", "after", "as_of", "known"})
            ecosystem = q.get("ecosystem", [None])[0]
            if ecosystem is not None:
                check(ecosystem in ECOSYSTEMS)
            limit = q.get("limit", ["100"])[0]
            check(re.fullmatch("[0-9]+", limit) and 1 <= int(limit) <= 500)
            after = ("", "")
            if "after" in q:
                check(re.fullmatch(ID + "/" + ID, q["after"][0]))
                after = tuple(q["after"][0].split("/"))
            as_of = parse_as_of(q, f)
            known = parse_known(q, f, as_of)
            selected = q.get("deployment_id", [None])[0]
            if selected is not None:
                visible(selected)
            n = int(limit)
            rows = list(islice(f.exposures(f.day, caller, selected, ecosystem, after, as_of=as_of, known=known), n + 1))
            return 200, encode(dict(exposures=rows[:n], has_more=len(rows) > n))

        b = decode(raw)
        adv_eco = f.advisories[ident]["ecosystem"] if op == "amendments" else None
        validate(op, b, adv_eco=adv_eco)
        check(key and len(key) <= 200)
        body = encode(b)
        prior = f.replies.get((caller, key))
        if prior:
            check(prior[:2] == (path, body), 409, "idempotency_key_reuse")
            return prior[2:]
        try:
            status, result = f.apply(op, ident, b, caller=caller)
        except Failure as error:
            status, result = error.response
        response = encode(result)
        event = [caller, key, path, body, status, response]
        try:
            with self.db:
                self.db.execute("INSERT INTO events VALUES (?)", (encode(event),))
        except sqlite3.Error:
            self.reload()
            raise
        f.replies[caller, key] = path, body, status, response
        return status, response


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle_api(self):
        content_type = "application/json"
        try:
            url = urlsplit(self.path)
            size = int(self.headers.get("Content-Length", 0))
            check(size >= 0)
            raw = self.rfile.read(size)
            if self.command == "GET" and url.path == "/health":
                status, data = 200, "{}"
            elif self.command == "GET" and url.path == "/dashboard":
                status, data = 200, _DASHBOARD_HTML
                content_type = "text/html; charset=utf-8"
            else:
                with store.lock:
                    status, data = store.dispatch(self.command, url, self.headers.get("Authorization", ""),
                                                  self.headers.get("Idempotency-Key"), raw)
        except Failure as exc:
            status, obj = exc.response
            data = encode(obj)
        except (ValueError, TypeError, RecursionError, OverflowError):
            status, data = 422, encode(Failure(422, "validation_failed").response[1])
        body_bytes = data.encode("utf-8") if data else b""
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        if body_bytes:
            self.wfile.write(body_bytes)

    do_GET = do_POST = handle_api


if __name__ == "__main__":
    store = Store()
    ThreadingHTTPServer.request_queue_size = 128
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()
