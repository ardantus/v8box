# V8Box Private Edition — implementation status

Branch: feat/v8box-ui-redesign. Version: 0.2.2-dev. Standalone, single node, owner-only control plane.

Status distinguishes tested module code from tested end-to-end behavior.

| Milestone | State | Evidence and remaining work |
| --- | --- | --- |
| M00 runtime | IMPLEMENTED | Deno 2.9.10, pinned npm lock; Lite server integration passed. Standard Docker CI passed for 0.2.1-dev; revised full Standard integration is configured for 0.2.2-dev and must be verified on the actual commit. |
| M01 security | IN_PROGRESS | Real sessions, owner-only admin, token scope and host checks, CSRF guard; no default password, webhook disabled without secret. Full external audit, TLS, broader quotas remain. |
| M02 projects | IMPLEMENTED | Persistent project CRUD; project/resource checks for Workerd bindings. Full tenant isolation deferred. |
| M03 isolated compute | IMPLEMENTED | Real Workerd 2026-12-23 binary; typed fetch handler, timeout, memory/concurrency limits, denied egress by default. Cold-start per invocation, legacy trusted code path kept. |
| M04 bindings | IN_PROGRESS | ENV, SECRETS, DB, R2_BUCKET, KV_NAMESPACE, QUEUE and DURABLE_OBJECT through Workerd-compatible API subset, live Lite tests. Full Cloudflare protocols/semantics and ASSETS/SERVICE remain unsupported. |
| M05 Pages | IMPLEMENTED | Safe ZIP deployment, static files, headers, ETag, conditional requests, redirects, explicit SPA rewrite, custom 404, rollback tested. Candidate ZIP preview and explicit promotion tested; asset manifest persistence, source build isolation remain. |
| M06 SQL | IMPLEMENTED | SQLite Lite and existing LibSQL explorer; actual HTTP CRUD smoke passed. D1 Worker binding uses a dedicated persistent SQLite database per binding name; separate API/UI explorer, bound SQL, transaction batch and deny unsafe SQL tested. Legacy LibSQL explorer data is not migrated. |
| M07 storage | IMPLEMENTED | Local R2 filesystem backs Lite S3 browser; Standard SeaweedFS not locally tested. No WORM or full R2 API compatibility. |
| M08 KV | IMPLEMENTED | SQLite UI/API; legacy JSON migration non-destructive, optional TTL. Worker KV text/JSON read/write and literal prefix keyset paging use same existing SQLite namespaces. |
| M09 queues | IN_PROGRESS | SQLite enqueue/lease/ack/nack/DLQ, idempotency and lease token; external consumer explicitly pulls. Opt-in Workerd queue handler dispatch, ack/retry/DLQ and leases tested. At-least-once; retry delay options and atomic sendBatch not equivalent to Cloudflare. |
| M10 Cron | IMPLEMENTED | Opt-in UTC scheduler invoked a real Worker, per-minute claims and restart protection. Legacy HTTP/params default preserved; opt-in scheduled handler with UTC time/cron/waitUntil tested. No native Workerd event dispatch protocol. |
| M11 durable objects | IN_PROGRESS | UI/API backed by same serialized SQLite state, migration verified. Persistent serialized actor class fetch and alarm delivery tested using existing SQLite store; bounded Worker WebSocket echo tested separately. No actor WebSocket hibernation, RPC, structured clone or native DO transaction semantics. |
| M12 secrets/routing | IN_PROGRESS | Scoped Workerd secret injection verified. Separate development preview ENV/secrets, no production data bindings/egress. Custom host routing and Caddy internal/public TLS config export tested locally; actual certificate issuance/reload and DNS require operator setup. Staging lifecycle remains. |
| M13 versions | IMPLEMENTED | Source/ZIP artifacts, checksum validation, actual Worker and Pages A→B→A response rollback verified. Isolated candidate preview and explicit promotion/rollback tested, preview capability invalidated after promotion. Concurrent deploy transactionality remains. |
| M14 observability | IN_PROGRESS | HTTP readiness and per-worker status/latency; metrics exist, full resource telemetry and controlled retention remain. |
| M15 Cloudflare | IN_PROGRESS | Optional token verification and encrypted token store; bounded account/zone/DNS inventory API with mocked test only. Live provider not tested; no DNS mutations/tunnel or native deployment. |
| M16 CLI | IN_PROGRESS | Authenticated CLI project, deployment, logs, queue, backup/verify/restore-preview; basic deploy and rollback commands. Remaining resource commands, profiles, import and full E2E remain. |
| M17 backup | IN_PROGRESS | Consistent local SQLite snapshot, manifest and isolated restore verified. Standard remote services require separate native snapshots; no scheduled/offsite/encrypted full backup pipeline. |
| M18 advanced | OPTIONAL | Existing UI/core retained; container source preparation is not reported as a running container. Optional runtime implementations remain incomplete. |
| M19 multi-user | DEFERRED | Existing records preserved, only owner sessions allowed through global admin until RBAC/isolation complete. |
| M20 HA | DEFERRED | Single-node first. |
| M21 commercial | OUT_OF_SCOPE | No WHMCS, reseller, billing or public signup. |
| M22 release | BLOCKED | Lite software tests available; Standard Compose, browser regression, security review, deployment load/benchmark and application compatibility still required. |

Do not replace working data or merge to main automatically. Preserve old JSON files and persistent volumes.
