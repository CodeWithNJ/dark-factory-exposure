import json, urllib.request
BASE = "http://127.0.0.1:18080"
def post(path, data, token="", key=""):
    h = {"Content-Type": "application/json"}
    if token: h["Authorization"] = "Bearer " + token
    if key: h["Idempotency-Key"] = key
    with urllib.request.urlopen(urllib.request.Request(BASE+path, json.dumps(data).encode(), h, method="POST")) as r:
        return r.status, r.read().decode()
seed = dict(teams=[dict(team_id="platform",token="demo-team")], deployments=[dict(team_id="platform",deployment_id="api-prod",windows=list(range(7)),criticality=5)],feed_token="demo-feed",scanner_token="demo-scan",ops_token="demo-ops")
print(post("/_test/reset", seed))
for i,v in enumerate(["1.0.0","1.1.0"]):
    print(post("/releases",dict(day=0,package="gateway",version=v),"demo-feed","release"+str(i)))
print(post("/advisories",dict(day=0,advisory_id="ADV-1",package="gateway",ranges=[dict(introduced=None,fixed="1.1.0")],severity=90,likelihood=700),"demo-feed","adv1"))
print(post("/deployments/api-prod/scans",dict(day=0,packages=[dict(package="gateway",version="1.0.0")]),"demo-scan","scan1"))
for path in ["/health","/summary","/exposures"]:
    req=urllib.request.Request(BASE+path,headers={"Authorization":"Bearer demo-ops"})
    with urllib.request.urlopen(req) as r: print(path,r.status,r.read().decode())
