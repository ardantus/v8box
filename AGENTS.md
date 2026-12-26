# AGENTS.md — V8Box Engineering Guidelines

## Repository Baseline

- **Primary Runtime:** Deno 2.9.10 with pinned npm dependencies; isolated Workerd adapter (`deno.json`, `deps.ts`, `server.ts`, `docker-compose.yml`).
- **Node.js Compatibility:** Presentation (`ui/`) and core security/project modules (`core/`) are written in standard TypeScript so they can also be unit- and integration-tested directly on Node.js 24+ (`node --test`) when Deno/Docker are unavailable.
- **License:** Apache-2.0 (retain unless explicitly instructed otherwise).

## Non-Negotiable Rules

1. Do not recreate V8Box from scratch or break working functionality.
2. Preserve the redesigned V8Box UI in `ui/`.
3. Do not replace real functionality with mocks or fabricated metrics.
4. Only mark a feature `VERIFIED` after executing real automated tests with recorded evidence.
5. Never commit secrets, production databases, private keys, or tokens.
6. Never overwrite unrelated uncommitted changes (e.g., `functions/hello.ts`).
7. Do not merge automatically into `main`.

## Milestone Workflow

1. Check `TODO.md` and `docs/IMPLEMENTATION-STATUS.md` before starting.
2. Implement real backend logic, persistence, validation, authorization, and UI wiring.
3. Add automated tests under `tests/` and run them in isolation.
4. Update `CHANGELOG.md`, `TODO.md`, and `docs/IMPLEMENTATION-STATUS.md`.
5. Commit milestone changes to the active feature branch.
