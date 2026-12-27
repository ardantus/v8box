# V8Box UI/UX Redesign

## Overview

This redesign transforms the V8Box administrative interface from standalone Tailwind-CDN dark templates inside `server.ts` into a cohesive, enterprise-grade self-hosted developer cloud platform while preserving 100% of existing backend behavior, routes, database namespaces, and storage integrations.

## Architecture Changes (Presentation Layer Only)

All presentation code has been extracted into a modular `ui/` directory with zero new backend dependencies:

- `ui/icons.ts` — Original V8Box SVG geometric logo, inline SVG favicon data URI, and inline Lucide SVG icons (zero external icon CDN dependency).
- `ui/styles.ts` — Self-contained V8Box CSS design system with light and dark mode CSS custom properties, responsive breakpoints (`375px`, `768px`, `1024px`, `1440px`, `1920px`), accessible focus rings, tables, forms, badges, tabs, code editor gutter, and toast notifications.
- `ui/layout.ts` — Shared application shell (`renderAppShell`) featuring:
  - Collapsible sidebar navigation grouped into 8 platform categories (Overview, Compute, Storage & Databases, Networking, AI & Automation, Security, Observability, Platform Management) with live navigation filtering.
  - Global header with breadcrumbs, infrastructure hostname badge, light/dark theme switcher (persisted in `localStorage` with anti-FOUC initialization), admin indicator, and logout link.
  - Toast notification container.
- `ui/pages.ts` — Redesigned templates for Login, Main Dashboard Overview, Workers List, Worker Detail (Code Editor with line numbers, Overview, Logs, Settings, and Planned tabs), Pages Manager, SQL Database Explorer, and Object Storage (S3 Browser).
- `ui/catalog.ts` — Read-only Service Catalog and Cloudflare Integration preview pages.
- `server.ts` — Delegates HTML rendering to `ui/pages.ts` and `ui/catalog.ts`, and adds read-only UI routes `/admin/workers`, `/admin/catalog`, and `/admin/cloudflare` protected by the existing `adminAuth` middleware.

## Brand & Visual Identity

- **Product Name:** V8Box
- **Tagline:** Your Cloud. Your Infrastructure.
- **Palette:** Brand Indigo (`#4F46E5`), Dark Navy (`#111827`), Secondary Blue (`#2563EB`), Light Background (`#F8FAFC`), Surface (`#FFFFFF`), Border (`#E2E8F0`), Primary Text (`#0F172A`), Secondary Text (`#64748B`), Success (`#16A34A`), Warning (`#D97706`), Error (`#DC2626`).
- **Typography:** Inter (with system sans-serif fallback) and JetBrains Mono (with monospace fallback).
- **Themes:** Full Light Mode and Dark Mode support without backend changes.

## Discovered Backend / Security Issues (Intentionally Not Modified)

Per project rules, backend behavior and security controls were not modified during this UI redesign. The following pre-existing items are documented for future backend hardening:

1. **Static Session Cookie Token:** `adminAuth` in `server.ts` validates `admin_session === "authenticated"` rather than a signed/random session token.
2. **Unauthenticated Git Webhook:** `POST /webhook/git` executes `git pull` without verifying a webhook signature/secret.
3. **XSS Risk in Unescaped Error Messages:** Previously, some inline error messages were interpolated without escaping; the new `ui/` templates consistently apply `escapeHtml()`.
4. **No Rate Limiting or Worker Execution Timeout:** `/run/:func` executes dynamic imports without per-IP rate limits or execution timeouts.
5. **Default Credentials Fallback:** `ADMIN_PASSWORD` falls back to `admin123` if unset in `.env`.
