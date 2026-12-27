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
When `DOMAIN` is a public name such as `lokal.my.id`, subdirectory routes work on the apex and `www` hosts (`/admin`, `/run/:func`, `/pages/:project`). Subdomain hosts `admin.`, `api.`, and `project.` remain available when those names resolve.

## Standard
Use `bash install.sh standard` or `docker compose -f docker-compose.yml up -d --build`. Existing libsql, Valkey and SeaweedFS volumes remain unchanged. Verify /ready before login. The bundled Caddy config is HTTP; configure trusted TLS separately before exposing outside a private network. Do not change existing encryption master key.

## Testing
```sh
npm test
npm run test:server
```
The latter starts a disposable Lite server and executes actual HTTP flows; no persistent production data is used. Standard Docker smoke must pass independently.

## Compatibility and migration
Legacy trusted Deno workers still run; select Workerd in Worker Settings for isolated fetch handlers. ENV, SECRETS and the documented D1/R2/KV/Queue/actor subset are supported through a private Workerd service bridge. Other types fail closed. Old JSON KV/object/queue files are retained and imported once; existing SQLite records take priority. Existing cron schedules will not execute until V8BOX_ENABLE_CRON=true. Sensitive demo query/upload Workers now require owner authentication. Restore preview never touches live data. Owner-only administration is intentional until complete workspace isolation is implemented.

## Worker bindings, events, previews and TLS (0.2.2-dev)

Create a project and assign its Worker and resources using Projects → Assign Resource (types
`workers`, `databases`, `buckets`, `kvNamespaces`, `queues`, `durableObjects`). Use the exact
resource names. Unassigned resources are available only to the default project. Internal
storage buckets and global DB/cache are reserved. Existing legacy resources are not renamed.
Create a bucket using the existing S3 browser first. The new D1 database file lives under
`storage/d1` and is automatically created on first query; use the Worker D1 panel in SQL
Database Explorer. This is intentionally separate from the legacy LibSQL namespace explorer.
KV, Queue, and actor state use the same SQLite stores as their admin views; R2 uses the
same configured S3 provider.

Example Worker Settings binding JSON:
```json
[
  {"name":"DB","type":"DB","target":"mydb"},
  {"name":"CACHE","type":"KV_NAMESPACE","target":"mycache"},
  {"name":"FILES","type":"R2_BUCKET","target":"my-bucket"},
  {"name":"TASKS","type":"QUEUE","target":"myqueue"},
  {"name":"COUNTER","type":"DURABLE_OBJECT","target":"counter","className":"Counter"}
]
```
Select Workerd. Use `env.DB.prepare("SELECT ...").bind(...).all()`,
`env.CACHE.get/put/delete/list`, `env.FILES.get/put/head/list/delete`,
`env.TASKS.send`, and `env.COUNTER.get(env.COUNTER.idFromName("name")).fetch(request)`.
The actor class must be a named export with a constructor receiving state and env.
Its JSON storage supports get/put/delete/list and alarm get/set/delete. This is a bounded
compatibility subset, not native Cloudflare Durable Objects. Nested actor calls, actor
WebSockets/hibernation, RPC, bulk bindings, and complete transaction semantics are not supported.
The Worker WebSocket checkbox enables basic isolated WebSocket forwarding for up to 60 seconds,
with 1 MiB message/buffer limits and the existing eight-process cap. It does NOT enable native DO sockets.

Opt in individually via environment variables (off by default; both Compose profiles pass them through):
```dotenv
V8BOX_ENABLE_CRON=true
V8BOX_ENABLE_QUEUE_CONSUMERS=true
V8BOX_ENABLE_ACTOR_ALARMS=true
V8BOX_ENABLE_PREVIEWS=true
```
Set Cron mode to Scheduled handler for `export default { scheduled(event, env, ctx) {} }`.
Existing Worker HTTP/params Cron remains default. Configure Queue consumers as a JSON array of
assigned queue names for `export default { queue(batch, env, ctx) {} }`. Delivery is at-least-once.
Failed leases retry and exhaust to DLQ. Acknowledge/retry actions are applied after successful
handler return; idempotent application logic is still required. Alarms are dispatched against
configured actor namespaces and retried with delay on failure.

In Deployments, choose preview, project ID, existing Workerd target or Pages name, and optionally
paste candidate Worker source or select a ZIP. The active deployment is not modified.
Open the separate `preview-<uuid>.<DOMAIN>` capability URL, which requires wildcard DNS
(or a localhost subdomain) and an enabled private preview network. No production secrets,
data bindings, egress or WebSockets are passed to preview. Set explicit development bindings
and development secrets in Worker Settings, if required. Treat the preview URL as sensitive;
it is not user-authenticated. Promote explicitly or roll back to an earlier production version.
Promotion changes the active source, not the production bindings. Full atomic multi-writer
deployment and separate staging data are future work.

For Standard custom routing, add the hostname and TLS mode in Routes & Domains, export the
Caddy configuration, review it and place it in `caddy-sites/routes.caddy`. That directory is
read-only inside Caddy. No certificates/DNS are created by the application.
- Local HTTP: a private host mapping/DNS to the proxy.
- Caddy internal TLS: private CA; install only the trusted Caddy root in your client trust store.
- Caddy public TLS: real public DNS and external ports 80/443 mapped to Caddy; configure firewall.
- Cloudflare origin HTTP: only behind a trusted private tunnel/proxy; TLS terminates there.
Validate before reloading: `docker compose exec caddy caddy validate --config /etc/caddy/Caddyfile`;
then `docker compose exec caddy caddy reload --config /etc/caddy/Caddyfile`.
The default 8080/8443 mappings are local development ports, not a public TLS deployment.
