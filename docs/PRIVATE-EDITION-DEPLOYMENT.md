# V8Box Private Edition Deployment Guide

V8Box is a lightweight, self-hosted, local-first serverless developer platform for private infrastructure, providing Workers-compatible compute, static hosting, data services, background jobs and optional Cloudflare integration.

## Single-Node Lite Profile (Recommended for Homelab / Proxmox VM)

- **Target:** 2–4 vCPU, 4 GB RAM, 40 GB SSD
- **Required:** No Kubernetes, no PostgreSQL, no Cloudflare account required.
- **Storage:** SQLite (`./storage/*.sqlite`) + Local R2 filesystem (`./storage/r2`) + JSON manifests.

## Running Locally

```bash
# With Deno (full server.ts)
deno task dev

# Run Private Edition automated tests (Node 24+)
node --test tests/*.test.ts

# Use Developer CLI
node cli.ts --help
node cli.ts doctor
```
