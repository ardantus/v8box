# Cloudflare compatibility (documented subset)

| Service | Current support | Limitations |
| --- | --- | --- |
| Workers | Real Workerd TypeScript fetch handler, ENV and encrypted secret references, scoped data/actor bridge, opt-in WebSocket and public egress | Trusted legacy function path separate; no full Wrangler compatibility; compatibility subset, not native Cloudflare protocol or full Wrangler |
| Pages | ZIP, safe extraction, MIME, headers, ETag/304, redirects, explicit SPA rewrite, 404, version rollback | Isolated candidate ZIP preview and promotion; no isolated source build or native Pages Functions |
| D1 | Dedicated persistent SQLite via Worker DB.prepare/bind/all/run/first/raw/batch and admin SQL panel | Separate from legacy SQL explorer; single statement per prepare/exec, bounded rows and size; no D1 sessions/bookmarks |
| R2 | Real local filesystem bucket provider for Lite; SeaweedFS for Standard | Worker put/get/head/list/delete; 4 MiB object bridge limit; no multipart, streaming upload, conditional ranges or object lock |
| KV | Persistent SQLite UI/API, TTL | Worker get/put/delete/list, literal prefix pagination; text values only, no bulk or metadata reads |
| Queues | Durable SQLite leases, retry, idempotency, DLQ; explicit consumer pulls | Opt-in queue handler invocation; explicit ack/retry and DLQ. At-least-once, no native protocol, sendBatch not atomic |
| Cron | Opt-in UTC scheduler executes a Worker HTTP/params request | Optional scheduled({scheduledTime,cron},env,ctx) through private event adapter; legacy HTTP remains default |
| Durable Objects | Serialized SQLite state and alarm registry | Serialized actor class fetch, JSON state, alarm handler; no actor WebSocket/hibernation/RPC/transaction compatibility. Separate Worker WebSocket proxy max 60 sec. |
| Cloudflare API | Optional encrypted scoped token, verification and account/zone/DNS read-only inventory | Live verification pending; no automatic DNS changes, native deployment, or tunnel provisioning |

Global Cloudflare network and commercial functionality are not required for Private Edition.
