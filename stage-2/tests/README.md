# Stage 2 Independent Black-Box Acceptance Suite

Written from `stage-1.md` and `stage-2.md` alone. Exercises only external HTTP and browser interfaces.

## Run HTTP + Policy + Load Tests Against a Running Service

```sh
EXPOSURE_BASE_URL=http://127.0.0.1:8080 python3 -B -m unittest discover -s stage-2/tests -p "test_*.py" -v
```

## Run Docker Lifecycle, SIGKILL Recovery & Stage-1 Migration Tests

```sh
python3 -B stage-2/tests/test_lifecycle_docker.py
```

## Run Dashboard Headless Browser Check (Playwright)

```sh
EXPOSURE_BASE_URL=http://127.0.0.1:8080 ~/df/starfield-buildathon-2026/.venv/bin/python -B stage-2/tests/test_dashboard_browser.py
```
