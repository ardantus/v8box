# Changelog

All notable changes to V8Box are documented in this file.

## [0.2.0-dev] - 2026-12-26

### Added
- **M00 (Baseline Audit & Governance):** Added `VERSION`, `AGENTS.md`, `SECURITY.md`, `ROADMAP.md`, `TODO.md`, `docs/BASELINE-AUDIT.md`, `docs/FEATURE-MATRIX.md`, `docs/ARCHITECTURE.md`, and `docs/IMPLEMENTATION-STATUS.md`.
- **UI Redesign:** Extracted presentation layer into `ui/icons.ts`, `ui/styles.ts`, `ui/layout.ts`, `ui/pages.ts`, and `ui/catalog.ts` with Light/Dark themes, responsive layout, Service Catalog, and read-only Cloudflare Integration preview.
- **M01 (Security Foundation):** Added `core/security.ts` implementing salted `scrypt` password hashing, cryptographically secure server-side sessions with expiry/revocation, login rate limiting, scoped API tokens, HMAC-SHA256 Git webhook verification, safe ZIP entry validation, secret redaction, and structured audit logging.
- **M02 (Projects & Resource Management):** Added `core/projects.ts` implementing persistent project CRUD, resource associations (workers, pages, databases, buckets, KV, queues, domains, env vars, quotas), and legacy resource migration helpers.
