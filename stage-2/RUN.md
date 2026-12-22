# Exposure Stage 2

Run from the repository root with Docker.

```sh
docker build -t exposure2 stage-2 && docker run --name exposure2-service -e PORT=8080 -p 8080:8080 exposure2
```

Check readiness with `curl http://localhost:8080/health` and open the operations dashboard at `http://localhost:8080/dashboard` (no token required to load the page; enter the ops token to view the fleet). All dependencies ship in the pinned Python image and the dashboard loads no external assets at runtime.

SQLite stores the reset and ordered request log in `/service/exposure.db`. Restart the same container to retain state. Use `GET /_test/export` and `POST /_test/import` to transfer state from either a Stage 1 or Stage 2 service. The reference policy is available in `domain.reference`.