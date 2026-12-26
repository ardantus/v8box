# V8Box implementation TODO — 0.2.2-dev

See [implementation status](docs/IMPLEMENTATION-STATUS.md) and [test evidence](docs/TEST-REPORT.md). Module tests are not full release verification.

- [x] Pin Deno/Workerd/npm and fix readiness/authenticated database smoke.
- [x] Real Lite SQLite, local storage, Workerd fetch execution, owner/auth scope controls.
- [x] Safe Pages install/headers/redirects/ETag, actual Worker and Pages rollback.
- [x] Connect KV/DO/Queue UI/API to SQLite with non-destructive JSON migration.
- [x] Opt-in scheduler, durable lease/ack/nack, consistent local backup/restore-preview and expanded CLI.
- [ ] Run Standard Compose CI on exact branch commit and fix actual failures.
- [x] Scoped D1/R2/KV/Queue/actor API subset through actual Workerd; scheduled and queue handlers, alarms, bounded Worker WebSocket.
- [ ] Full CF native binding semantics, actor WebSocket/hibernation/RPC/transactions, large object streaming, D1 session/bookmark compatibility.
- [x] Isolated Worker/Pages preview, dev secrets, promotion, custom hostname and Caddy config export.
- [ ] Full staging/data environment lifecycle, concurrent deploy transaction safety, operator live public DNS/TLS.
- [ ] Optional Cloudflare live read-only verification with authorized scoped token; later explicit writes only.
- [ ] Backup remote LibSQL/Valkey/SeaweedFS, encrypted offsite/retention, restore test into disposable instance.
- [ ] Complete CLI and browser E2E tests, workload benchmarks and private edition acceptance (M22).
- [ ] M18 advanced optional; M19 multi-user, M20 HA deferred, M21 commercial out of scope.
