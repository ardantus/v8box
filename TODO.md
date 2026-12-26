# V8Box Implementation TODO

## Completed / Verified
- [x] **M00:** Baseline audit, runtime verification, `VERSION`, `AGENTS.md`, `SECURITY.md`, `ROADMAP.md`, `CHANGELOG.md`, `docs/BASELINE-AUDIT.md`, `docs/FEATURE-MATRIX.md`, `docs/ARCHITECTURE.md`.
- [x] **UI Redesign:** Modular `ui/` design system, Light/Dark themes, responsive shell, Service Catalog, Cloudflare Integration preview.

## Active Milestones
- [x] **M01 — Security Foundation:**
  - [x] Implement `core/security.ts` (scrypt hashing, server-side sessions, rate limiting, scoped API tokens, audit log with redaction, safe ZIP validation, HMAC Git webhook).
  - [x] Wire `core/security.ts` into `server.ts` preserving login/logout UI.
  - [x] Add & run `tests/security.test.ts` via `node --test` (7/7 PASS).
- [x] **M02 — Projects & Resource Management:**
  - [x] Implement `core/projects.ts` (persistent project CRUD, resource associations, quotas, legacy migration).
  - [x] Wire `/admin/api/projects` endpoints into `server.ts`.
  - [x] Add & run `tests/projects.test.ts` via `node --test` (1/1 PASS).

## Upcoming Milestones (M03–M22)
- [ ] M03: Real Workerd runtime adapter & sandboxing
- [ ] M04: Worker lifecycle & scoped service bindings
- [ ] M05: Pages manifests, immutable deploys & Git builds
- [ ] M06–M11: D1, R2, KV, Durable Queues, Cron Triggers, Durable Objects
- [ ] M12–M17: Secrets, Versioning/Rollback, Real Observability, Cloudflare Integration, CLI, Backup/Restore
- [ ] M18–M22: Optional Advanced Services, Multi-user/RBAC, Multi-node HA, Commercial Edition, Compatibility Matrix
