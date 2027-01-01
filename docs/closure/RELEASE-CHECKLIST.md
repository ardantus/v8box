# V8Box Production Closure — Release Checklist

- [x] M00: Baseline audit & closure docs complete
- [x] M01: Warm Workerd pool, egress deny-by-default, control-plane security (`VERIFIED_LOCAL`)
- [x] M02: Git build pipeline, immutable artifacts, active-delete protection, canary routing (`VERIFIED_LOCAL`)
- [x] M03: SQLite WAL telemetry, monotonic Prometheus, UTC time buckets (`VERIFIED_LOCAL`)
- [x] M04: Trusted proxy IP, IP/CIDR policy engine, per-route rate limit, security events (`VERIFIED_LOCAL`)
- [x] M05: Workers AI binding + AI Gateway (encrypted creds, chat/embed, fallback, telemetry — `VERIFIED_LOCAL`; external providers `NOT_VERIFIED`)
- [x] M06: SERVICE/ASSETS/ANALYTICS bindings & Scoped Cache API (`VERIFIED_LOCAL`)
- [x] M07: SQLite-checkpointed Durable Workflows with crash-resume (`VERIFIED_LOCAL`)
- [x] M08: SQLite Vector store (`lite_exact_search`) & honest capability detection (`PARTIAL` — Docker/Chromium absent on host)
- [x] M09: RBAC policy matrix & last-owner protection (`VERIFIED_LOCAL`; external Cloudflare live account `NOT_VERIFIED`)
- [x] M10: Append-only tamper-evident audit chain & AES-256-GCM encrypted backup (`VERIFIED_LOCAL`)
- [ ] M11: Standard Compose CI (Docker), Playwright Chromium browser E2E, and operator external live smoke (`BLOCKED` — see `BLOCKERS.md`)

**Release Decision:** `NOT_READY` (for full production release) — **Lite local core is `VERIFIED_LOCAL` with 0 test failures**, but production release gates require running Standard Compose CI (`docker compose`), Playwright Chromium E2E, and operator-authorized external provider smoke tests in an environment with Docker and Chromium installed.
