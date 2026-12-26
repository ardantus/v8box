# V8Box Cloudflare Compatibility Matrix

| Service | Supported Subset | Unsupported / Differences |
| --- | --- | --- |
| **Workers (M03/M04)** | `export default { async fetch(request, env, ctx) }`, Workerd Cap'n Proto config generation, `compatibility_date`, `wrangler.jsonc`/`wrangler.toml` subset | Global edge network, Workers Analytics Engine, mTLS |
| **Pages (M05)** | ZIP deploy, asset manifests, ETag, `_headers`, `_redirects`, SPA fallback | Cloudflare Edge Functions (Pages Functions) |
| **D1 (M06)** | `prepare()`, `bind()`, `all()`, `first()`, `run()`, `batch()`, `exec()` backed by local SQLite | Distributed global read replicas, Time Travel |
| **R2 (M07)** | `put()`, `get()`, `head()`, `delete()`, `list()`, custom metadata, local FS / SeaweedFS / S3 | Object Lock / WORM unless provider supports it |
| **KV (M08)** | `put()`, `get()`, `delete()`, `list()` with `prefix`, `expirationTtl`, `metadata` (SQLite) | Global eventual consistency across PoPs |
| **Queues (M09)** | `enqueue()`, `pull()` with lease, `ack()`, `nack()` with exponential backoff, idempotency, DLQ | Cloudflare global queue fan-out |
| **Cron Triggers (M10)** | 5-field UTC cron expressions, overlap prevention, persistent schedule registry | Sub-minute cron |
| **Durable Objects (M11)** | Serialized per-object execution, SQLite state, transactions, alarms | Global single-point-of-coordination across regions |
