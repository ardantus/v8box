# V8Box Production Closure — Test Evidence

## M00 Baseline (HEAD `f258654`)
- **Timestamp (UTC):** 2027-01-01T17:10:45Z
- **Command:** `npm test` (`node --test tests/*.test.ts`)
- **Exit Code:** `0`
- **Result:** 31/31 passed, 0 failed, 0 skipped (duration: 7.38s)
- **Notes:** Includes real Workerd TypeScript execution, SQLite persistence, scrypt auth, sessions, CSRF, tokens, D1, R2, KV, Queues, Cron, DO, Workflows, Backup, CLI.

- **Command:** `npm run test:server` (`bash scripts/test-platform-integration.sh`)
- **Exit Code:** `0`
- **Result:** `PLATFORM_INTEGRATION:PASS` (duration: 27s) — DB UI smoke (13/13), auth/CSRF/token scope, Workerd TS + secrets + rollback, D1/KV/R2/Queue/Cron/DO/WebSocket, Pages preview/promotion/rollback, custom host route, backup/restore, CLI.

## Final M00–M11 Verification (Branch `feat/production-closure-m00-m11`)
- **Timestamp (UTC):** 2027-01-01T17:19:51Z
- **Command:** `npm test` (`node --test tests/*.test.ts`)
- **Exit Code:** `0`
- **Result:** **44/44 passed**, 0 failed, 0 skipped (duration: 39.6s)
- **Command:** `npm run test:server` (`bash scripts/test-platform-integration.sh`)
- **Exit Code:** `0`
- **Result:** **`PLATFORM_INTEGRATION:PASS`** (duration: 28s)
- **Release Gate Status:** `NOT_READY` for full production (Docker Standard Compose CI, Playwright Chromium browser E2E, and operator external live provider smoke tests are `BLOCKED` / `NOT_VERIFIED` in this host environment; see `BLOCKERS.md`).

## Final Production Integration Verification (Branch `feat/final-production-integration`)
- **Timestamp (UTC):** 2027-01-02T01:45:00Z
- **Command:** `npm test` (`node --test tests/*.test.ts`, including `tests/m11-final-integration.test.ts`)
- **Result:** **46/46 passed**, 0 failed, 0 skipped.
- **Note:** `npm run test:server` starts Deno cleanly (`Listening on http://0.0.0.0:18741/`), while sandboxed `curl` to localhost requires running outside the network-restricted sandbox (`BypassSandbox` / host shell). Docker, Chromium/Playwright, and external live provider credentials remain `BLOCKED` / `NOT_VERIFIED` on this host (see `BLOCKERS.md`).
