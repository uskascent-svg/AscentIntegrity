# Free-tier deployment

This repository includes a Render Blueprint in [`render.yaml`](../render.yaml) for a no-cost demonstration deployment:

- `ascentintegrity-api`: Docker web service using the backend image.
- `ascentintegrity-web`: static frontend with the API URL injected at build time.
- `DATABASE_URL`: wired to the Blueprint's free Render PostgreSQL instance for a short-lived demo.

## Deploy

1. Push this repository to GitHub.
2. In Render, create a new Blueprint and select this repository and the `main` branch.
3. Deploy the Blueprint. It provisions the free Render PostgreSQL resource and generates the API secret through `generateValue`.
4. Confirm `https://<api-host>/ready` returns `{"status":"ready"}` and open `https://<api-host>/docs` for the API documentation.
5. If you change either service name, update `CORS_ORIGINS` on the API and `VITE_API_URL` on the static site to the final HTTPS URLs, then redeploy the frontend.

## Important free-tier limits

The free deployment is suitable for demos and development validation only. The API uses `/tmp/private_storage` in the Blueprint, so uploaded evidence is not durable across restarts or redeploys. Use an object store with versioning/WORM retention and a managed database with backups before handling real evidence.

Render's free PostgreSQL resource is temporary and has no backups. Use it only for a demo; before relying on the platform, migrate `DATABASE_URL` to an external managed PostgreSQL service with backups. A free external database may also have limits, suspension rules, or storage quotas; review its current terms before relying on it.

This product verifies byte-level integrity and signed records. A `VERIFIED` result does not prove that a document is factually true, authentic in origin, lawfully collected, or legally admissible.
