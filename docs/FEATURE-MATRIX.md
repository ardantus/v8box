# V8Box Feature Matrix

| Capability | Milestone | Maturity State | Notes |
| --- | --- | --- | --- |
| Redesigned Admin UI & Themes | UI | VERIFIED | Light/Dark mode, responsive shell, `ui/` modules |
| Baseline Audit & Docs | M00 | VERIFIED | `docs/BASELINE-AUDIT.md`, `docs/ARCHITECTURE.md` |
| Secure Password Hashing & Sessions | M01 | IN_PROGRESS | `core/security.ts` + `server.ts` integration |
| Login Rate Limiting & Audit Logs | M01 | IN_PROGRESS | Sliding-window limiter + redacted JSONL audit log |
| Scoped API Tokens & Safe ZIP | M01 | IN_PROGRESS | Bearer tokens + ZIP path/size/count validation |
| Projects & Resource Associations | M02 | IN_PROGRESS | `core/projects.ts` + persistent CRUD APIs |
| Legacy Workers (`/run/:func`) | Legacy | IMPLEMENTED | Deno dynamic import + `{ db, cache, s3 }` |
| Static Pages (`/pages/:project`) | Legacy | IMPLEMENTED | ZIP upload + static file serving |
| LibSQL Database Explorer | Legacy | IMPLEMENTED | Multi-database namespace CRUD & SQL query |
| SeaweedFS S3 Browser | Legacy | IMPLEMENTED | Bucket & object CRUD |
| Workerd Runtime | M03 | PLANNED | Official Workerd adapter |
| Worker Bindings & Wrangler Import | M04 | PLANNED | Scoped `env` bindings |
| D1-Compatible SQL API | M06 | PLANNED | Isolated SQLite/LibSQL provider |
| R2-Compatible Storage | M07 | PLANNED | Local FS / SeaweedFS / S3 / R2 |
| KV Namespace Service | M08 | PLANNED | SQLite (Lite) / Valkey (Standard) |
| Durable Queues | M09 | PLANNED | Leases, retries, DLQ |
| Cron Triggers | M10 | PLANNED | Persistent scheduler |
| Durable Objects | M11 | PLANNED | SQLite-backed stateful actors |
| Secrets & Routing | M12 | PLANNED | Encrypted at rest |
| Deployment Versioning & Rollback | M13 | PLANNED | Immutable releases |
| Real Observability | M14 | PLANNED | Metrics, logs, Prometheus |
| Cloudflare Integration | M15 | PLANNED | Read-only preview in `/admin/cloudflare` |
| Developer CLI | M16 | PLANNED | `v8box` CLI |
| Backup & Disaster Recovery | M17 | PLANNED | 3-2-1-1-0 strategy |
| Multi-user & Tenant Isolation | M19 | PLANNED | RBAC & workspaces |
