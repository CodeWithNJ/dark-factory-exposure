import json, urllib.request, time, datetime
base="http://127.0.0.1:18080"
def request(path, token="", body=None, key=""):
    headers={}
    if token: headers["Authorization"]="Bearer "+token
    if key: headers["Idempotency-Key"]=key
    if body is not None: headers["Content-Type"]="application/json"
    req=urllib.request.Request(base+path, data=json.dumps(body).encode() if body is not None else None, headers=headers)
    start=time.perf_counter()
    with urllib.request.urlopen(req) as res:
        value=json.loads(res.read())
        print(f'{req.get_method()} {path} -> {res.status} ({(time.perf_counter()-start)*1000:.1f} ms)')
        print(json.dumps(value,indent=2,sort_keys=True))
        return value
print("Stage 1 live HTTP demonstration",datetime.datetime.now().astimezone().isoformat())
request("/health")
request("/summary","demo-ops")
request("/exposures","demo-ops")
request("/advisories/ADV-1/exploited","demo-feed",{"day":0},"demo-exploit")
request("/summary","demo-ops")
request("/plans","demo-ops",{"day":0,"slots":1},"demo-plan")
request("/plans","demo-ops",{"day":0,"slots":1},"demo-plan")

