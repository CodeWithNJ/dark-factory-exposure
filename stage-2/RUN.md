# Exposure Stage 1

Run from the repository root with Docker.

```sh
docker build -t exposure1 stage-1 && docker run --name exposure1-service -e PORT=8080 -p 8080:8080 exposure1
```

Check readiness with `curl http://localhost:8080/health`. Initialize the fleet with the Stage 1 reset request. All dependencies ship in the pinned Python image. Runtime needs no network access beyond inbound HTTP.

SQLite stores the reset and ordered request log in /service/exposure.db. Restart the same container to retain state. Removing the container removes its writable layer. Use GET /_test/export before replacement and POST /_test/import to restore. Treat exports as sensitive because they include token history. The checksum detects accidental changes. It does not authenticate the sender.

The service serializes operations and commits each completed keyed request before responding. Recovery replays accepted events and retains the original response bytes for retries. The reference policy is available in domain.reference.
