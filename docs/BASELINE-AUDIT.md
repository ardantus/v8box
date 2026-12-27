# V8Box Baseline Audit (M00)

**Audit Date:** 2026-12-26  
**Branch:** `feat/v8box-ui-redesign` (branched from `0c6420e`)

## 1. Repository & Runtime Findings

| Area | Verified Fact |
| --- | --- |
| Primary Runtime | **Deno** (`deno.json`, `deps.ts`, `deno.lock`, `server.ts`, `docker-compose.yml` using `denoland/deno:alpine-1.40.0`). |
| Node.js `package.json` | Not present in this repository tree; no `tsconfig.json`, `cli.ts`, `queue.ts`, `durable_objects.ts`, `cache_purge.ts`, or `rate_limit.ts` exist yet. |
| Tracked `v8box.db` | Not present in this tree; LibSQL is configured via `LIBSQL_URL`. |
| Unstaged Pre-existing Change | `functions/hello.ts` has a pre-existing unstaged modification (preserved untouched). |
| Local Host Tooling | Node.js `v24.23.0` is available (`node:sqlite`, `node:crypto`, `node:test`, native TS stripping). `deno` and `docker` are not installed in this execution environment. |

## 2. Existing Functional Inventory

- **Control Plane & Auth (`server.ts`):** Hono HTTP server with subdomain routing (`admin`, `api`, wildcard pages) and localhost fallback (`/admin`, `/run/:func`, `/pages/:project`).
- **Workers (`./functions/*.ts`):** Dynamic import execution with injected `{ db, cache, s3 }` context and file-based execution logs (`./logs/*.log`).
- **Pages (`./storage/pages/*`):** ZIP upload (`JSZip`), extraction, and static file serving.
- **SQL Database:** LibSQL client with logical namespace tables (`__v8box_databases`, `__v8box_tables`) and CRUD + raw SQL endpoints.
- **Object Storage:** AWS S3 SDK targeting SeaweedFS (`ListBuckets`, `CreateBucket`, `DeleteBucket`, `ListObjectsV2`, `PutObject`, `DeleteObject`, `CopyObject`).
- **Cache:** Valkey/Redis client (`deno.land/x/redis@v0.32.1`), injected into Workers as `cache`.
- **UI (`ui/`):** Redesigned server-rendered V8Box UI (`ui/icons.ts`, `ui/styles.ts`, `ui/layout.ts`, `ui/pages.ts`, `ui/catalog.ts`).

## 3. Baseline Security & Reliability Findings

1. **Static Session Cookie:** `admin_session === "authenticated"` (fixed string, no server-side store, no expiry/revocation). -> *Addressed in M01*.
2. **Plaintext Password Comparison:** `body.password === config.adminPassword` with `admin123` default fallback. -> *Addressed in M01*.
3. **No Login Rate Limiting:** Brute-force attempts against `POST /admin/login` are unthrottled. -> *Addressed in M01*.
4. **Unauthenticated Git Webhook:** `POST /webhook/git` executes `git pull` without HMAC signature verification. -> *Addressed in M01*.
5. **Unbounded ZIP Extraction:** `POST /admin/pages/upload` lacks file-count, total-size, and normalized path-traversal guards. -> *Addressed in M01*.
6. **No Scoped API Tokens or Audit Logs:** Administrative actions are not audited and API automation requires the static admin cookie. -> *Addressed in M01*.
7. **In-Process Worker Execution:** Workers execute via dynamic `import()` in the control-plane process. -> *Planned for M03 (Workerd)*.
