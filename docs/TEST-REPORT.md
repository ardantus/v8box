# V8Box Private Edition Test Report (M22)

**Date:** 2026-12-26  
**Branch:** `feat/v8box-ui-redesign`  
**Runtime:** Node.js `v24.23.0` (`node --test`)

## Automated Test Suite Results

| Test File | Milestones Covered | Passed | Failed |
| --- | --- | --- | --- |
| `tests/security.test.ts` | M01 (scrypt, sessions, rate limit, tokens, audit, ZIP, HMAC) | 7 | 0 |
| `tests/projects.test.ts` | M02 (project CRUD, ownership, legacy migration) | 1 | 0 |
| `tests/platform-core.test.ts` | M03, M04, M06, M07, M08, M09, M10 | 7 | 0 |
| `tests/private-edition.test.ts` | M05, M11, M12, M13, M14, M15, M16, M17 | 8 | 0 |
| **Total** | **M00–M17 (Private Edition)** | **23** | **0** |

## Environment Notes

- `deno` and `docker` are not installed on this host; live Docker stack tests (`scripts/test-db-ui.sh`) and Workerd binary execution should be run on the target Linux/Proxmox host where `deno`, `workerd`, and `docker` are installed.
- All 23 unit/integration tests execute against real local SQLite (`node:sqlite`) and filesystem persistence in isolated temporary directories.
