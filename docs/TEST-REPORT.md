# V8Box Private Edition — test evidence (0.2.2-dev)

2026-12-26, disposable Linux cloud workspace: Node 24.24.0, Deno 2.9.10, Workerd 2026-12-23.

- `npm test`: **31 passed, 0 failed** (original 26 plus 5 regressions). Includes actual Workerd process TypeScript execution and timeout; migration/lease/access/Cron checks. Cloudflare inventory response is mocked, not live.
- `npm run test:server`: **PASS**, starts actual isolated Lite server. No production account, Docker volumes, external Cloudflare, or existing project data used. Authenticated database smoke **13/13** steps.
- Real HTTP assertions: owner login and rejection of forged cookie, cross-origin mutation and insufficient scope; legacy Worker; Workerd source + secret binding; Worker A→B→A and Pages A→B→A by rollback; static nested asset, custom headers, ETag 304, redirect, SPA and 404; opt-in Cron execution; SQLite KV/object state and queue idempotency, lease token and acknowledgement; consistent backup and checksum + independent restored SQLite query; authenticated CLI list and queue send.
- Shell scripts parse; workflow and both Compose files parse as YAML.
- Standard Docker/LibSQL/Valkey/SeaweedFS stack was not executed on this workstation (Docker unavailable). Prior 0.2.1-dev passed Standard Docker CI. The revised 0.2.2-dev CI runs the complete disposable integration in both Lite and Standard, plus Caddy private CA TLS verification; verify the exact commit run. No current-browser or full production compatibility test; no production deployment occurred.

No current workload benchmark. Earlier 163 MiB figure predates this runtime change and must not be used as a current benchmark.

0.2.2-dev expands the disposable integration with real scoped D1, R2, KV and Queue operations,
SQL denial and rollback, queue retry/DLQ, scheduled handler, serialized persisted actor state and
alarm delivery, basic Worker WebSocket echo, separate development Worker preview and Pages ZIP
preview with explicit promotion/rollback, custom host routing and Caddy config export. New
admin forms render and inline JavaScript parses; this is not a full browser click-through.
No production data, real public hostname or Cloudflare provider write was used.
