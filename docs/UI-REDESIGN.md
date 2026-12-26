# V8Box Developer Platform — UI/UX Redesign Documentation

## 1. Executive Summary

**V8Box** is a lightweight, local-first, self-hosted serverless developer cloud platform engineered for homelabs, edge environments, personal infrastructure, and future commercial hosting.

This document details the complete UI/UX redesign executed under branch `feat/v8box-ui-redesign`. The redesign transforms V8Box from an unstyled, disparate set of administrative prototypes into a cohesive, high-density, enterprise developer platform inspired by Cloudflare Developer Platform, Vercel, and Railway, while establishing a distinctive, original V8Box visual identity.

Strict architectural guardrails were maintained throughout:
- **Zero backend rewrites**: Deno/Node execution handlers, dynamic imports, and `{ db, cache, s3 }` service injection remain untouched.
- **Contract preservation**: All existing REST endpoints, query parameters, multipart uploads, and JSON contracts are 100% preserved.
- **DOM ID stability**: All critical DOM element IDs (`#databaseSelect`, `#tableSelect`, `#sqlQuery`, `#whereClause`, `#insertRowData`, `#bucketSelect`, `#uploadFile`, etc.) and JavaScript handlers were retained and enhanced with accessible feedback.
- **Honest status indicators**: Unimplemented or future capabilities (e.g. Cron Triggers, Workflows, Queues, Durable Objects, AI Gateway) are explicitly labeled with `Planned` or `Coming Soon` badges without mock functionality.

---

## 2. Visual Design System & Brand Identity

### 2.1 Brand Identity & Color Palette

| Token | Hex Value | Role / Usage |
|---|---|---|
| **Brand Indigo** | `#4F46E5` | Primary brand accent, primary CTA buttons, active sidebar state, logo center |
| **Brand Indigo Hover** | `#4338CA` | Hover state for interactive primary actions |
| **Dark Navy** | `#111827` | High-contrast dark backgrounds, shell chrome, dark surface borders |
| **Secondary Blue** | `#2563EB` | Worker endpoint links, code preview highlights, documentation accents |
| **Light Canvas** | `#F8FAFC` | Primary light mode background (neutral slate-50) |
| **Surface White** | `#FFFFFF` | Light mode card surfaces, navigation panels, modal containers |
| **Border Neutral** | `#E2E8F0` | Light mode card borders, divider lines, table row dividers (slate-200) |
| **Dark Border** | `#1E293B` | Dark mode surface borders, table lines (slate-800) |
| **Dark Surface** | `#0F172A` | Dark mode elevated cards, inputs, dropdowns (slate-900) |
| **Primary Text** | `#0F172A` | Light mode primary typography (slate-900); white in dark mode |
| **Muted Text** | `#64748B` | Secondary labels, descriptions, column headings (slate-500/slate-400) |
| **Success Emerald** | `#16A34A` | Healthy status tags, successful log badges, database execution alerts |
| **Warning Amber** | `#D97706` | Experimental feature tags, destructive operation warnings |
| **Error Crimson** | `#DC2626` | Failure badges, delete buttons, error alerts |

### 2.2 Typography Hierarchy

- **UI & Display Typography**: `Plus Jakarta Sans` — modern geometric grotesque sans-serif with high legibility at micro sizes (11px–14px) and tight letter-spacing for headlines.
- **Monospace & Code Typography**: `JetBrains Mono` — ligatures, clear punctuation distinction, and calibrated character metrics for SQL queries, table schemas, execution logs, and API paths.
- **Tabular Figures**: Enforced via `tabular-nums` CSS across numerical values (durations, memory sizes, record counts) to prevent visual jitter.

### 2.3 Iconography

An internal suite of 25+ standalone, lightweight SVG icons (`ICONS`) based on Lucide design geometry was embedded directly into `/ui.ts`. No external CDNs, third-party tracking scripts, or font files are required, guaranteeing full air-gapped homelab and on-premise compatibility.

---

## 3. Information Architecture & Navigation Shell

The global application shell (`renderAppShell`) provides consistent layout hierarchy, quick navigation, and instant feedback.

### 3.1 Global Header
- **V8Box Brandmark**: Custom geometric SVG logo with branded indigo hexagon and core node.
- **Breadcrumbs Navigator**: Displays current path hierarchy (e.g. `Compute > Workers > Edit echo.ts`) with clickable parent navigation.
- **Quick Search (Ctrl+K / Cmd+K)**: Built-in resource search dialog allowing keyboard navigation across Workers, Pages, Databases, S3 Storage, and Settings.
- **Theme Switcher**: Instant toggle between Light and Dark mode with `v8box-theme` persistence in `localStorage`. Zero flash of unstyled content (FOUC) guaranteed by inline preflight execution.
- **Target Host Info**: Real infrastructure host indicator displayed in header and footer.
- **Authentication Status & Logout**: Direct session termination (`/admin/logout`) clearing the `admin_session` cookie.

### 3.2 Sidebar Navigation Structure
Organized strictly according to developer infrastructure domains:

1. **Overview**
   - **Dashboard / Platform Overview** (`/admin/overview`) — Available
   - **Workers Compute** (`/admin` / `/admin/workers`) — Available
   - **Pages Hosting** (`/admin/pages`) — Available
   - **Activity & Logs** (`/admin/activity`) — Available
2. **Storage & Databases**
   - **SQL Database Explorer** (`/admin/database`) — Available (LibSQL / SQLite)
   - **Object Storage (S3)** (`/admin/s3`) — Available (SeaweedFS / S3)
   - **KV Storage** — Planned (Powered by Valkey backend)
   - **Durable Objects** — Planned (CLI available via `durable_objects.ts`)
   - **Message Queues** — Planned (CLI available via `queue.ts`)
   - **Vector Database** — Planned
3. **Ecosystem & Tools**
   - **Service Catalog** (`/admin/services`) — Available
   - **Cloudflare Bridge** (`/admin/cloudflare`) — Available
4. **Planned Capabilities** (Expandable / clearly badged)
   - **Networking**: Custom Domains, Edge SSL/TLS, Cloudflare Tunnels (cloudflared)
   - **AI & Automation**: AI Gateway, Workers AI, Browser Automation
   - **Observability**: Metrics & Analytics, Audit Logging
   - **Platform Management**: Automated Backups, Secret Management

---

## 4. Detailed View Specifications

### 4.1 Authentication Page (`renderLoginPage`)
- **Visuals**: Centered branded card with subtle border, V8Box logo, system description, target hostname badge, and air-gapped runtime footnote.
- **Password Visibility**: Eye toggle button (`#passwordInput`) allowing operators to inspect entered secrets.
- **Validation & Loading**: Form submission immediately triggers loading indicator on `#loginBtn` and shows crisp error alerts on invalid credentials.
- **Preserved Endpoint**: Native POST to `/admin/login` setting standard `admin_session=authenticated` cookie.

### 4.2 Main Dashboard Overview (`renderOverviewPage`)
- **Real Infrastructure KPIs**:
  - Total Active Workers count (reads `./functions/*.ts`).
  - Total Pages projects count (reads `./storage/pages/*`).
  - Total Databases count (queries LibSQL metadata table).
  - Total S3 Buckets count (queries S3 endpoint).
- **Service Topology Overview**: Real-time connection descriptors for Worker Runtime, LibSQL Engine, Valkey Cache, and S3 Storage.
- **Recent Invocations**: Live log stream displaying the 10 most recent execution events, durations, and HTTP status codes.

### 4.3 Workers Compute (`renderWorkersListPage` & `renderWorkerEditorPage`)
- **Workers Listing**: High-density table featuring worker name, direct `/run/:func` invocation endpoint, one-click copy button, file size in KB, and Edit/Delete controls.
- **Code Editor**: Clean full-height editor for TypeScript functions with monospace font, tab size 2, and quick copy controls.
- **Test Request Panel**: Executes instant client-side testing against the worker endpoint without leaving the workspace.
- **Execution Log Inspector**: Real-time viewer displaying the last 50 execution entries with microsecond timestamps and status badges.
- **Context Injection Cheatsheet**: Embedded developer reference displaying `{ db, cache, s3 }` signatures and usage examples.

### 4.4 Pages Hosting (`renderPagesPage`)
- **Bundle Upload Area**: File selector supporting static `.zip` archives with custom subdomain identifier input.
- **Deployments Table**: Lists all active websites, file counts, and direct preview links (`http://localhost:3000/pages/:project`).
- **Destructive Confirmation**: Safety confirmation modal before deleting project assets from disk.

### 4.5 LibSQL Database Explorer (`renderDatabasePage`)
- **Dual-Pane Layout**: Database namespaces selector and virtual table schema inspector.
- **Namespace Management**: Create new database namespaces or delete existing ones with zero risk to metadata tables.
- **Visual Table Schema**: JSON/tree representation of table columns, primary keys, auto-increment, and nullable constraints.
- **Data Grid with Inline Actions**: Interactive table grid displaying records, pagination, row edit prompts, and deletion triggers.
- **Filter & Search Bar**: Parameterized `WHERE` clause and argument inputs to safely query database tables.
- **Raw SQL Console**: Monospace query execution box with results grid and execution time reporting.

### 4.6 S3 Object Storage Browser (`renderS3Page`)
- **Bucket Controls**: Bucket dropdown switcher, new bucket creation, bucket rename (copy + delete), and bucket deletion.
- **Object Browser**: Grid showing object keys, human-readable file sizes (KB/MB), last modified timestamps, and deletion controls.
- **File Uploader**: Drag-and-drop or file picker with optional custom key path prefix.

### 4.7 Future-Ready Service Catalog (`renderServiceCatalogPage`)
- **Capability Cards**: Structured catalog classifying all platform services into Compute, Data, AI, Network & Security, and Platform.
- **Honest Status Badges**:
  - `Available`: Functionality is live and operational right now.
  - `Experimental`: CLI or background tooling exists in the repository.
  - `Planned`: Feature is documented on the product roadmap for future releases.
  - `Not Configured`: Feature requires external API credentials (e.g. Cloudflare Token).

### 4.8 Cloudflare Bridge (`renderCloudflarePage`)
- **Network Synchronization**: Configuration interface for Cloudflare API tokens, Tunnel routing (`cloudflared`), and DNS sync.
- **Local Cache Invalidation**: Operational cache purging tool connected to Valkey cache backend by tag or prefix.

### 4.9 Activity & Execution Logs (`renderActivityPage`)
- **Log Aggregator**: Scans `./logs/*.log` files and presents an aggregated, chronological timeline of worker executions, durations in ms, and error messages.

---

## 5. Responsive & Accessibility Implementation

- **Desktop-First Density**: Optimized for developer workstations with compact tables, 12px/13px data grids, and keyboard accessibility.
- **Tablet Breakpoint (`md: 768px`)**: Sidebar transitions from fixed drawer to static column; two-column cards wrap gracefully.
- **Mobile Drawer (`sm: 640px`)**: Off-canvas sliding navigation controlled via hamburger button with smooth backdrop overlay.
- **Accessibility & Contrast**: High-contrast ratios meeting WCAG 2.1 AA standards in both light and dark themes. Clear focus rings (`focus:ring-2 focus:ring-indigo-500`) across all interactive inputs.
- **Toast Notifications**: Non-blocking toast engine (`showToast(message, type)`) delivering immediate feedback on CRUD operations and copies.
