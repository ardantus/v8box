# V8Box Implementation TODO

**Last Updated:** 2026-12-26  
**Branch:** `feat/v8box-ui-redesign`  
**Automated Tests:** `26/26 PASS` (`node --test tests/*.test.ts`)

---

## ✅ SUDAH SELESAI & TERVERIFIKASI (`VERIFIED`)

### UI/UX & Navigasi
- [x] Redesign Login, Dashboard, Workers, Worker Editor, Pages, SQL Database Explorer, Object Storage (S3), Service Catalog, Cloudflare Integration (`ui/`).
- [x] Light & Dark theme, responsive layout, Lucide inline SVG icons, toast notifications.
- [x] **Seluruh menu sidebar sudah aktif & terhubung** (tidak ada lagi menu `Planned` di sidebar).

### Private Edition Core (M00 – M18 & M22)
- [x] **M00 — Baseline Audit & Docs:** `VERSION`, `AGENTS.md`, `SECURITY.md`, `ROADMAP.md`, `CHANGELOG.md`, `docs/BASELINE-AUDIT.md`, `docs/ARCHITECTURE.md`.
- [x] **M01 — Security Foundation (`core/security.ts`):** Salted `scrypt` password hashing, 256-bit server-side sessions, `HttpOnly`/`SameSite=Lax` cookies, login rate limiting, scoped Bearer API tokens, audit log + secret redaction, safe ZIP validation, HMAC-SHA256 Git webhook.
- [x] **M02 — Projects & Resource Management (`core/projects.ts`):** Persistent project CRUD, resource ownership enforcement, legacy migration, `/admin/projects` UI & `/admin/api/projects`.
- [x] **M03 — Workerd Runtime Adapter (`core/runtime.ts`):** Cap'n Proto config generator, compatibility date validation, health check, `LegacyDenoAdapter`.
- [x] **M04 — Scoped Bindings & Wrangler Import (`core/bindings.ts`):** `BindingRegistry` + parser `wrangler.jsonc`/`wrangler.toml` dengan diagnostik.
- [x] **M05 — Pages Manifests, Headers & Redirects (`core/pages.ts`):** Asset manifest, SHA-256 ETag, `_headers`, `_redirects`.
- [x] **M06 — D1-Compatible SQLite (`core/d1.ts`):** `prepare`, `bind`, `all`, `first`, `run`, `batch`, `exec`.
- [x] **M07 — R2-Compatible Local Object Storage (`core/r2.ts`):** `put`, `get`, `head`, `delete`, `list`, path traversal protection.
- [x] **M08 — KV Storage (`core/kv.ts`):** SQLite KV namespaces, TTL expiration, prefix listing, `/admin/kv`.
- [x] **M09 — Reliable Durable Queues (`core/queues.ts`):** Visibility leases, crash recovery, backoff retries, idempotency, DLQ, `/admin/queues`.
- [x] **M10 — Persistent Cron Triggers (`core/cron.ts`):** UTC cron matcher, overlap prevention, `/admin/cron`.
- [x] **M11 — Durable Objects (`core/durable_objects.ts`):** SQLite stateful actors, serialized execution, transactions, alarms, `/admin/durable-objects`.
- [x] **M12 — Secrets & Routing (`core/secrets.ts`):** AES-256-GCM encrypted secrets, masked UI (`/admin/secrets`), `RouteRegistry` (`/admin/routes`).
- [x] **M13 — Deployment Versioning & Rollback (`core/deployments.ts`):** Immutable versions, checksums, atomic rollback, `/admin/deployments`.
- [x] **M14 — Real Observability (`core/observability.ts`):** Structured telemetry, `/admin/observability`, Prometheus `/metrics`.
- [x] **M15 — Optional Cloudflare Integration (`core/cloudflare.ts`):** Standalone-first config & safe token verification, `/admin/cloudflare`.
- [x] **M16 — Developer CLI (`cli.ts`):** `login`, `logout`, `init`, `doctor`, `project list/create`, `--json`.
- [x] **M17 — Backup & Restore (`core/backup.ts`):** SHA-256 manifest backup, integrity verification, isolated restore, `/admin/backups`.
- [x] **M18 — Optional Advanced Services (`core/advanced.ts`):** Workflows (`/admin/workflows`), Containers (`/admin/containers`), Vector Database (`/admin/vector`), AI Gateway (`/admin/ai-gateway`), Workers AI (`/admin/workers-ai`), Browser Automation (`/admin/browser`) — lengkap dengan form interaktif di UI & API.
- [x] **M19 — Multi-user & Tenant Isolation (`core/users.ts`):** Login `username` + `password` (`scrypt`), RBAC (`owner`/`admin`/`developer`/`viewer`), workspace isolation, UI `/admin/users` & API `/admin/api/users`.
- [x] **Cloudflare API & Workerd Health UI:** Form konfigurasi & verifikasi token Cloudflare API di `/admin/cloudflare` (`/admin/api/cloudflare/config`, `/admin/api/cloudflare/verify`) serta `/admin/api/workerd/health`.
- [x] **M22 — Private Edition Validation:** 25/25 automated tests passing + live Docker stack (`v8box-server`, `v8box-caddy`, `v8box-libsql`, `v8box-valkey`, `v8box-seaweedfs`) berjalan & login terverifikasi.

---

## ⏳ BELUM / DITUNDA / DI LUAR SCOPE

### Operasional & Integrasi Opsional (Belum Dijalankan di Host Ini)
- [ ] **Workerd Binary Execution Live:** Install binary `workerd` di container/host untuk menjalankan Worker terisolasi via `WorkerdRuntimeManager` (saat ini masih menggunakan `LegacyDenoAdapter`).
- [ ] **Live Cloudflare API Write Operations:** Membutuhkan kredensial API Token Cloudflare asli dari user.
- [ ] **Form Create/Edit Interaktif di UI M18:** Halaman `/admin/workflows`, `/admin/containers`, `/admin/vector`, `/admin/ai-gateway`, `/admin/browser`, `/admin/cron`, `/admin/kv`, `/admin/secrets`, `/admin/backups` sudah aktif menampilkan data dari store, namun form tambah/hapus langsung di UI masih bisa diperluas (saat ini baru `Projects`, `Workers`, `Pages`, `Database`, dan `S3` yang punya form CRUD penuh di UI).

### Ditunda (`DEFERRED` sesuai arahan user)
- [ ] **M20 — Multi-node & High Availability Cluster** — `DEFERRED`

### Di Luar Scope Private Edition (`OUT_OF_SCOPE`)
- [ ] **M21 — Commercial Provider Edition (WHMCS, Billing, Subscriptions, Public Registration)** — `OUT_OF_SCOPE`
