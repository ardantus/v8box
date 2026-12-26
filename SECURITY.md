# V8Box Security Policy

## Reporting a Vulnerability

Please report security issues privately to the repository maintainer rather than opening a public issue.

## Current Security Model (M01)

- **Password Hashing:** Salted `scrypt` (`N=16384, r=8, p=1`) with constant-time comparison (`timingSafeEqual`).
- **Sessions:** Cryptographically random 256-bit session tokens stored server-side with expiry and explicit revocation on logout.
- **Cookies:** `HttpOnly`, `SameSite=Lax`, `Path=/` (and `Secure` when served over HTTPS).
- **Login Rate Limiting:** Sliding-window per-IP rate limiting on `POST /admin/login`.
- **Scoped API Tokens:** Hashed bearer tokens with explicit scopes, expiration, and revocation.
- **Audit Logging:** Structured append-only audit log of administrative actions with automatic secret redaction.
- **Safe ZIP Extraction:** Path traversal protection, maximum file count, and maximum uncompressed size limits.
- **Webhook Verification:** HMAC-SHA256 signature validation (`X-Hub-Signature-256`) when `GIT_WEBHOOK_SECRET` is configured.

## Remaining Hardening Gates Before Public Multi-Tenant Use

- Workerd / VM-level sandbox isolation for untrusted Worker code (M03).
- Multi-user RBAC and strict tenant isolation (M19).
- Automated backup and restore verification (M17).
