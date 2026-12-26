# Cloudflare compatibility (documented subset)

| Service | Current support | Limitations |
| --- | --- | --- |
| Workers | Real Workerd TypeScript fetch handler, ENV and encrypted secret references, opt-in public egress | Trusted legacy function path separate; no full Wrangler compatibility; native state/data bindings not wired |
| Pages | ZIP, safe extraction, MIME, headers, ETag/304, redirects, explicit SPA rewrite, 404, version rollback | No isolated source build, preview serving or native Pages Functions |
| D1 | Local SQLite and D1 compatibility module | SQL admin explorer does not imply D1 binding availability |
| R2 | Real local filesystem bucket provider for Lite; SeaweedFS for Standard | Native Worker R2 binding not wired; no object lock |
| KV | Persistent SQLite UI/API, TTL | Native Worker binding not wired |
| Queues | Durable SQLite leases, retry, idempotency, DLQ; explicit consumer pulls | No native queue event delivery |
| Cron | Opt-in UTC scheduler executes a Worker HTTP/params request | No native scheduled event payload |
| Durable Objects | Serialized SQLite state and alarm registry | No native actor invocation/alarm delivery/WebSockets |
| Cloudflare API | Optional encrypted scoped token, verification and account/zone/DNS read-only inventory | Live verification pending; no automatic DNS changes, native deployment, or tunnel provisioning |

Global Cloudflare network and commercial functionality are not required for Private Edition.
