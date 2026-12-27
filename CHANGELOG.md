# Changelog

All notable changes to V8Box are documented in this file.

## [0.2.2-dev] - 2026-12-27

- Admin, worker, and Pages can be reached on the apex domain and `www` through subdirectory routes, while `admin.`, `api.`, and project subdomains keep the existing host routing.

## [0.2.2-dev] - 2026-12-26

- Real Workerd service bridge for a documented subset of D1, R2, KV, Queue, and persistent actors. Per-invocation scoped capabilities; D1 uses bounded dedicated SQLite subprocesses.
- Opt-in scheduled and queue handlers with lease/retry/DLQ, serialized actor fetch/alarm, opt-in non-hibernating Worker WebSocket proxy. Existing HTTP Cron remains the default.
- Isolated Worker/Pages candidate previews, development-only ENV/secret configuration, explicit promotion and rollback. Preview host must be enabled on a private network.
- Custom host routing before admin routes, route conflict/ownership validation, operator-reviewed Caddy TLS config export, added project assignment and D1/preview/runtime UI controls.
- Extended disposable Lite integration and Standard Compose CI; full Cloudflare native compatibility, actor WebSocket hibernation, live public TLS/DNS, and concurrent deploy atomicity remain unverified or unsupported.

## [0.2.1-dev] - 2026-12-26

- Pinned runtime and dependency lock, actual Lite SQLite/local storage and readiness checks, real authenticated CI.
- Owner-only control plane, scoped API tokens, host and origin protections, no logged/default password, fail-closed webhook.
- Real bounded Workerd TypeScript fetch execution with ENV/secret bindings; existing trusted legacy runtime retained.
- Safe static ZIP serving, redirects/headers/ETag and verified Worker/Pages artifact rollback.
- SQLite KV/DO/queue UI with idempotent migrations, lease tokens, and opt-in Cron.
- Local SQLite backup snapshots, checksum verification and isolated restore preview, CLI commands, optional Cloudflare read-only inventory.
- Accurate feature states and remaining gaps. No claim of production release readiness.

## [0.2.0-dev] - 2026-12-26

### Added
- **M00 (Baseline Audit & Governance):** Added `VERSION`, `AGENTS.md`, `SECURITY.md`, `ROADMAP.md`, `TODO.md`, `docs/BASELINE-AUDIT.md`, `docs/FEATURE-MATRIX.md`, `docs/ARCHITECTURE.md`, and `docs/IMPLEMENTATION-STATUS.md`.
- **UI Redesign:** Extracted presentation layer into `ui/icons.ts`, `ui/styles.ts`, `ui/layout.ts`, `ui/pages.ts`, and `ui/catalog.ts` with Light/Dark themes, responsive layout, Service Catalog, and read-only Cloudflare Integration preview.
- **M01 (Security Foundation):** Added `core/security.ts` implementing salted `scrypt` password hashing, cryptographically secure server-side sessions with expiry/revocation, login rate limiting, scoped API tokens, HMAC-SHA256 Git webhook verification, safe ZIP entry validation, secret redaction, and structured audit logging.
- **M02 (Projects & Resource Management):** Added `core/projects.ts` implementing persistent project CRUD, resource associations (workers, pages, databases, buckets, KV, queues, domains, env vars, quotas), and legacy resource migration helpers.
- **M03–M04 (Workerd Runtime & Bindings):** Added `core/runtime.ts` (Workerd Cap'n Proto generator, health check, Legacy Deno adapter) and `core/bindings.ts` (scoped binding registry + `wrangler.jsonc`/`wrangler.toml` parser with diagnostics).
- **M06–M10 (Core Platform Services):** Added `core/d1.ts` (D1-compatible SQLite), `core/r2.ts` (R2-compatible local filesystem bucket with path traversal protection), `core/kv.ts` (SQLite KV with TTL & prefix list), `core/queues.ts` (durable SQLite queues with visibility leases, backoff retries, idempotency, and DLQ), and `core/cron.ts` (persistent UTC cron registry).
