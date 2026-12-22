# Exposure Stage 4

Run from the repository root with Docker.

```sh
docker build -t exposure4 stage-4 && docker run --name exposure4-service -e PORT=8080 -p 8080:8080 exposure4
```

Check readiness with `curl http://localhost:8080/health` and open the operations dashboard at `http://localhost:8080/dashboard` (no token required to load the page; enter the ops token to view the fleet). All dependencies ship in the pinned Python image and the dashboard loads no external assets at runtime.

SQLite stores the reset, import metadata, and ordered request log in `/service/exposure.db`. Restart the same container to retain state. Use `GET /_test/export` and `POST /_test/import` to transfer state from a Stage 3 or Stage 4 service. The starting policy is available in `domain.reference`.
