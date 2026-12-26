# V8Box Private Edition — implementation status

Branch: feat/v8box-ui-redesign. Version: 0.2.1-dev. Standalone, single node, owner-only control plane.

Status distinguishes tested module code from tested end-to-end behavior.

| Milestone | State | Evidence and remaining work |
| --- | --- | --- |
| M00 runtime | IMPLEMENTED | Deno 2.9.10, pinned npm lock; Lite server integration passed. Standard Docker CI still needs to pass. |
| M01 security | IN_PROGRESS | Real sessions, owner-only admin, token scope and host checks, CSRF guard; no default password, webhook disabled without secret. Full external audit, TLS, broader quotas remain. |
| M02 projects | IMPLEMENTED | Persistent project CRUD; project/resource checks for Workerd bindings. Full tenant isolation deferred. |
| M03 isolated compute | IMPLEMENTED | Real Workerd 2026-12-23 binary; typed fetch handler, timeout, memory/concurrency limits, denied egress by default. Cold-start per invocation, legacy trusted code path kept. |
| M04 bindings | IN_PROGRESS | ENV and encrypted SECRETS verified through Workerd, unsupported data bindings fail closed. D1/R2/KV/Queue actor binding bridge still required. |
| M05 Pages | IMPLEMENTED | Safe ZIP deployment, static files, headers, ETag, conditional requests, redirects, explicit SPA rewrite, custom 404, rollback tested. Preview URL, asset manifest persistence, custom TLS and build isolation remain. |
| M06 SQL | IMPLEMENTED | SQLite Lite and existing LibSQL explorer; actual HTTP CRUD smoke passed. Separate D1 compatibility module tested, native binding not wired. |
| M07 storage | IMPLEMENTED | Local R2 filesystem backs Lite S3 browser; Standard SeaweedFS not locally tested. No WORM or full R2 API compatibility. |
| M08 KV | IMPLEMENTED | SQLite UI/API; legacy JSON migration non-destructive, optional TTL. Native Worker bindings not yet supported. |
| M09 queues | IN_PROGRESS | SQLite enqueue/lease/ack/nack/DLQ, idempotency and lease token; external consumer explicitly pulls. Automatic Cloudflare-style queue event handler not implemented. |
| M10 Cron | IMPLEMENTED | Opt-in UTC scheduler invoked a real Worker, per-minute claims and restart protection. Legacy HTTP/params semantics, not native scheduled event. |
| M11 durable objects | IN_PROGRESS | UI/API backed by same serialized SQLite state, migration verified. Native actor dispatch, alarm delivery, WebSockets not wired. |
| M12 secrets/routing | IN_PROGRESS | Scoped Workerd secret injection verified. Custom host route registry connected; external DNS/TLS and environment lifecycle remain. |
| M13 versions | IMPLEMENTED | Source/ZIP artifacts, checksum validation, actual Worker and Pages A→B→A response rollback verified. Preview serving/promotion and concurrent deploy transactionality remain. |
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
