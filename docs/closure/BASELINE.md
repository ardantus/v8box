# V8Box Production Closure — Baseline Audit (M00)

- **Audit Date (UTC):** 2027-01-01T17:12:00Z
- **Repository HEAD:** `f258654930979d811ae39e117c8b55fd814fd43e` (`feat(ui,security): add token delete, audit clear, global table paging/search/filter, and traffic wave metrics`)
- **Working Branch:** `feat/production-closure-m00-m11`
- **Untracked User Files Preserved:** `docker-compose.override.yml`, `functions/gempa.ts`
- **Toolchain Verified:**
  - Node.js `v24.23.0` (`/home/ardan/.nvm/versions/node/v24.23.0/bin/node`)
  - Deno `2.9.10` (`./node_modules/.bin/deno`)
  - Workerd `1.20261223.1` (`./node_modules/.bin/workerd`)
  - TypeScript `5.9.3` (`./node_modules/.bin/tsc`)
  - Docker / Podman: not installed on host (containerd/nerdctl present in `/usr/local/bin`, no Docker daemon)
  - Chromium / Playwright: not installed in baseline environment

## Factual Baseline Verification at HEAD (`f258654`)

| Area | File & Lines | Verified Baseline Behavior | Gap to Production Closure |
| --- | --- | --- | --- |
| **Observability** | `core/observability.ts:1-95`, `ui/platform-pages.ts`, `server.ts` | Synchronous `fs.appendFileSync` to `./logs/telemetry.jsonl`; `maxEvents = 5000`; `toPrometheusText()` computes counters from the 5000-event window (counters drop when window slides); UI traffic chart uses modulo-by-index wave instead of UTC time buckets; Pages/static hits not centrally instrumented. | Needs async SQLite WAL ingest, monotonic Prometheus counters, real UTC time-bucketed queries, central ingress instrumentation for Workers + Pages + errors, and real live log tail. |
| **Runtime & Isolation** | `core/runtime.ts:1-303`, `core/workerd-wrapper.ts:1-76`, `server.ts` | Forks a new `workerd` process per invocation (up to 8 concurrent), ignores stderr, no warm isolate pool, no egress deny-by-default enforcement, legacy Deno import still available without explicit opt-in gate. | Needs warm pool keyed by `(project, worker, revision, configHash)`, concurrency/queue/backpressure 429/503, stderr/stdout capture, egress policy, and explicit opt-in legacy mode. |
| **Deployments** | `core/deployments.ts:1-161`, `server.ts` | Stores immutable artifact file + SHA-256 checksum and atomic rollback of source/ZIP; lacks Git repo per project, isolated build runner, config/binding/secret-ref versioning, active-artifact delete protection, and canary weighted routing. | Needs Git webhook/build pipeline, isolated build queue, full immutable artifact metadata, transactional activation, active-delete protection, and canary weighted routing. |
| **Network Security & WAF** | `core/security.ts:1-387`, `core/access.ts:1-46`, `server.ts` | Has scrypt auth, sessions, login rate limit, CSRF, audit redaction; lacks trusted-proxy IP normalization, IP/CIDR allow/deny/TTL policy engine, per-route rate limiting, security event store, and WAF integration. | Needs real client IP extraction, IP/CIDR/path/method policy engine, per-route token-bucket/sliding-window rate limiter, security events UI/API, and admin allowlist. |
| **Workers AI & AI Gateway** | `core/advanced.ts`, `server.ts`, `core/bindings.ts` | Basic CRUD registry + proxy chat; `enabled` flag not enforced on invocation; no `env.AI.run()` runtime binding; no encrypted credentials or SSRF/egress guard; no streaming/fallback/quota/cost estimation. | Needs encrypted provider credentials, enabled enforcement, `env.AI.run()` binding via scoped bridge, OpenAI-compatible `/v1/chat/completions` & `/v1/embeddings`, streaming, retries/fallbacks, and usage telemetry. |
| **Bindings, Pages, Data & Cache** | `core/bindings.ts`, `core/binding-bridge.ts`, `core/d1.ts`, `core/r2.ts`, `core/kv.ts`, `core/pages-runtime.ts` | Supports D1, R2, KV, Queue, DO, Secrets bindings; lacks `SERVICE` (worker-to-worker) binding, `ASSETS` binding, Pages Functions/middleware, R2 multipart/range streaming, Cache API with tag purge, and Analytics Engine binding. | Needs `SERVICE` & `ASSETS` bindings, Pages Functions convention, R2 range/multipart/ETag, scoped Cache API, and Analytics Engine write/query. |
| **Queues, Cron, DO & Workflows** | `core/queues.ts`, `core/cron.ts`, `core/durable_objects.ts`, `core/advanced.ts` | Queues have lease/ack/nack/DLQ; Cron has UTC validation + 1 claim/min; DO has serialized storage + alarms; Workflows execute synchronously without checkpoint/resume across crashes. | Needs atomic `sendBatch`, queue pause/resume/redrive, cron misfire/overlap/history, DO transaction semantics, and durable SQLite-checkpointed Workflows with crash resume. |
| **Advanced Compute** | `core/advanced.ts` | Container registry is metadata/source-only; Browser job runner is HTML fetch; Vector store is JSON linear scan. | Needs explicit capability/runner separation (NOT_CONFIGURED when daemon absent), honest HTTP Fetch vs Playwright Browser Rendering, and SQLite-backed Vector store with dimension/metadata/namespace enforcement + `VECTORIZE` binding. |
| **Hybrid CF, CLI & RBAC** | `core/cloudflare.ts`, `core/access.ts`, `core/users.ts`, `cli.ts` | Cloudflare read-only inventory; `access.ts` is owner-only; `cli.ts` has basic commands. | Needs RBAC role/project matrix (owner/admin/developer/viewer), Cloudflare mode enforcement + dry-run plan, and expanded CLI with machine-readable output. |
| **Backup & Audit Integrity** | `core/backup.ts`, `core/security.ts`, `server.ts` | Local backup + checksum + restore-preview; `Clear Audit` endpoint can erase audit trail; no tamper-evident hash chain or encrypted backup archive. | Needs append-only tamper-evident audit chain (remove/restrict Clear Audit), encrypted backup manifest, isolated restore verification, and real dependency health probes. |

## Baseline Test Results (HEAD `f258654`)
- `npm test` (`node --test tests/*.test.ts`): **31/31 PASS** (7.38s).
- `npm run test:server` (`scripts/test-platform-integration.sh`): Executed in disposable temp directory (results recorded in `TEST-EVIDENCE.md`).

## Secret Locations Inventory (Values Redacted)
- `.env` (local runtime env — gitignored)
- `storage/secrets.json` (AES-256-GCM encrypted secrets at rest)
- `storage/tokens.json` (SHA-256 hashed API tokens)
- `storage/sessions.json` (hashed/opaque session tokens)
- `storage/users.json` (scrypt password hashes)

## Release SLO / Benchmark Targets (Single-Node Lite Baseline)
- Warm Workerd invocation p95 latency: < 50 ms (local loopback)
- Cold Workerd invocation p95 latency: < 500 ms
- Error rate under normal load: 0%
- Backup + verify + isolated restore RTO (Lite): < 5 s
- Process RSS under idle Lite profile: < 250 MB
