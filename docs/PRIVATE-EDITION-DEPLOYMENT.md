# V8Box Private Edition deployment

Use the pinned Node 24 toolchain to install Deno 2.9.10 and Workerd. No Cloudflare account or billing service is required.

## Lite (one private server)
From the existing checkout, run `bash install.sh lite` (requires Docker Compose). It creates a strong local environment only when absent and never overwrites existing source, credentials or volumes. Port 8080 binds to loopback by default. For LAN access use an appropriately secured reverse proxy or explicitly set V8BOX_BIND_ADDRESS; do not expose the legacy Deno runtime publicly.

Without Docker, on a Node 24 Linux host:
```sh
npm ci --ignore-scripts
export V8BOX_PROFILE=lite DOMAIN=localhost PORT=8000
# Set ADMIN_PASSWORD and persist a unique V8BOX_MASTER_KEY securely first
npm start
```
Open http://localhost:8000/admin/login. Lite uses actual SQLite/local filesystem, not a silent fallback for failed Standard services.

## Standard
Use `bash install.sh standard` or `docker compose -f docker-compose.yml up -d --build`. Existing libsql, Valkey and SeaweedFS volumes remain unchanged. Verify /ready before login. The bundled Caddy config is HTTP; configure trusted TLS separately before exposing outside a private network. Do not change existing encryption master key.

## Testing
```sh
npm test
npm run test:server
```
The latter starts a disposable Lite server and executes actual HTTP flows; no persistent production data is used. Standard Docker smoke must pass independently.

## Compatibility and migration
Legacy trusted Deno workers still run; select Workerd in Worker Settings for isolated fetch handlers. ENV and SECRETS are supported; other scoped Worker bindings fail with a diagnostic until integrated. Old JSON KV/object/queue files are retained and imported once; existing SQLite records take priority. Existing cron schedules will not execute until V8BOX_ENABLE_CRON=true. Sensitive demo query/upload Workers now require owner authentication. Restore preview never touches live data. Owner-only administration is intentional until complete workspace isolation is implemented.
