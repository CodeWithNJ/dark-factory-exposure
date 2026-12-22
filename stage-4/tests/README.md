# Stage 4 Independent Black-Box Acceptance Suite

Written strictly from `stage-1.md`, `stage-2.md`, `stage-3.md`, and `stage-4.md` before reading any Stage 4 implementation code or diff. Exercises only external HTTP and browser interfaces.

## Run HTTP + Policy + Load + Regression Tests Against a Running Service

```sh
EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest discover -s stage-4/tests -p "test_*.py" -v
```

## Run Docker Lifecycle, Network Isolation, SIGKILL Recovery & Stage-3 Migration Tests

```sh
python3 -B stage-4/tests/test_lifecycle_docker_s4.py
```

## Run Dashboard Headless Browser Check (Playwright)

```sh
EXPOSURE_BASE_URL=http://127.0.0.1:8080 ~/df/starfield-buildathon-2026/.venv/bin/python -B stage-4/tests/test_dashboard_browser_s4.py
```
