# Stage 3 Independent Black-Box Acceptance Suite

Written from `stage-1.md`, `stage-2.md`, and `stage-3.md` alone. Exercises only external HTTP and browser interfaces.

## Run HTTP + Policy + Load Tests Against a Running Service

```sh
EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest discover -s stage-3/tests -p "test_*.py" -v
```

## Run Docker Lifecycle, Network Isolation, SIGKILL Recovery & Stage-2 Migration Tests

```sh
python3 -B stage-3/tests/test_lifecycle_docker_s3.py
```

## Run Dashboard Headless Browser Check (Playwright)

```sh
EXPOSURE_BASE_URL=http://127.0.0.1:8080 ~/df/starfield-buildathon-2026/.venv/bin/python -B stage-3/tests/test_dashboard_browser_s3.py
```
