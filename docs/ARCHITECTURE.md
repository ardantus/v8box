# V8Box Architecture

## System Overview

```mermaid
flowchart TD
    Client["Browser / API Client / CLI"] --> Gateway["Caddy Reverse Proxy / Direct Localhost"]
    Gateway --> ControlPlane["V8Box Control Plane (server.ts + ui/)"]
    ControlPlane --> Security["Security Core (core/security.ts)<br/>scrypt, Sessions, Rate Limit, API Tokens, Audit"]
    ControlPlane --> Projects["Project Registry (core/projects.ts)<br/>Projects, Resource Ownership, Quotas"]
    ControlPlane --> WorkerRuntime["Worker Runtime<br/>Legacy Deno Adapter / Future Workerd (M03)"]
    ControlPlane --> PagesEngine["Static Pages Engine<br/>Safe ZIP Extract + Static Serving"]
    ControlPlane --> LibSQL["SQL Database (LibSQL / SQLite)"]
    ControlPlane --> Valkey["Cache / KV (Valkey)"]
    ControlPlane --> S3["Object Storage (SeaweedFS / S3 / Local FS)"]
```

## Deployment Profiles

| Profile | Target Footprint | Core Components | Optional Services |
| --- | --- | --- | --- |
| **Lite** | ~1–2 vCPU, 2 GB RAM | Control Plane, SQLite/LibSQL, Local Static & Object Storage, Caddy | None required |
| **Standard** | ~2–4 vCPU, 4 GB RAM | Lite + Valkey, SeaweedFS/S3, Queue Consumer, Cron Scheduler | External S3 |
| **Advanced** | Scale-out / Dedicated | Standard + NATS JetStream, PostgreSQL, AI Gateway, Browser Automation, Multi-node | All opt-in |

## Module Responsibilities

- `server.ts`: HTTP routing, middleware, legacy worker execution, pages serving, database & S3 endpoints.
- `ui/`: Server-rendered V8Box UI design system (`icons.ts`, `styles.ts`, `layout.ts`, `pages.ts`, `catalog.ts`).
- `core/security.ts`: Password hashing, server-side sessions, login rate limiting, scoped API tokens, HMAC webhook verification, safe ZIP validation, secret redaction, audit logging.
- `core/projects.ts`: Persistent project model, resource associations, quotas, and legacy resource assignment.
