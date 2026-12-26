import { icon } from "./icons.ts";
import { renderAppShell, escapeHtml } from "./layout.ts";

type ServiceState = "Available" | "Experimental" | "Planned" | "Not Configured";

interface CatalogService {
  name: string;
  description: string;
  state: ServiceState;
  href?: string;
}

interface CatalogGroup {
  title: string;
  icon: string;
  services: CatalogService[];
}

const CATALOG_GROUPS: CatalogGroup[] = [
  {
    title: "Compute",
    icon: "cpu",
    services: [
      { name: "Workers", description: "Serverless TypeScript functions running on the Deno V8 runtime with injected db, cache, and s3.", state: "Available", href: "/admin/workers" },
      { name: "Pages", description: "Static website hosting with ZIP auto-extraction and subdomain/path routing.", state: "Available", href: "/admin/pages" },
      { name: "Cron Triggers", description: "Scheduled worker execution on cron intervals.", state: "Planned" },
      { name: "Workflows", description: "Durable multi-step execution pipelines.", state: "Planned" },
      { name: "Containers", description: "Containerized long-running workloads.", state: "Planned" },
    ],
  },
  {
    title: "Data",
    icon: "database",
    services: [
      { name: "SQL Database (LibSQL)", description: "SQLite-compatible relational database with logical namespaces and SQL explorer.", state: "Available", href: "/admin/database" },
      { name: "Object Storage (S3)", description: "SeaweedFS S3-compatible bucket and object management.", state: "Available", href: "/admin/s3" },
      { name: "KV Storage", description: "Key-value store backed by Valkey (injected in Workers as cache; no UI yet).", state: "Experimental" },
      { name: "Durable Objects", description: "Strongly consistent stateful compute primitives.", state: "Planned" },
      { name: "Queues", description: "Asynchronous background job queues.", state: "Planned" },
      { name: "Vector Database", description: "Vector embeddings storage and similarity search.", state: "Planned" },
    ],
  },
  {
    title: "AI",
    icon: "sparkles",
    services: [
      { name: "AI Gateway", description: "Unified proxy, caching, and observability for LLM providers.", state: "Planned" },
      { name: "Workers AI", description: "Serverless inference endpoints integrated with Workers.", state: "Planned" },
      { name: "Browser Automation", description: "Headless browser rendering and scraping workflows.", state: "Planned" },
    ],
  },
  {
    title: "Network & Security",
    icon: "shield",
    services: [
      { name: "Custom Domains", description: "Subdomain routing via Caddy reverse proxy (configured in Caddyfile / .env).", state: "Not Configured" },
      { name: "Cloudflare Integration", description: "Future DNS, Tunnel, CDN, and external R2/D1 integration module.", state: "Planned", href: "/admin/cloudflare" },
      { name: "DNS Management", description: "Programmatic DNS record management.", state: "Planned" },
      { name: "Tunnel", description: "Zero-trust ingress tunnel for private homelab / on-prem deployments.", state: "Planned" },
      { name: "Access & Secrets", description: "Per-worker encrypted secrets and fine-grained access policies.", state: "Planned" },
      { name: "Rate Limits", description: "Per-IP and per-worker request throttling.", state: "Planned" },
    ],
  },
  {
    title: "Platform",
    icon: "layers",
    services: [
      { name: "Git Deployment", description: "Basic /webhook/git endpoint exists for git pull; full CI/CD UI is planned.", state: "Experimental" },
      { name: "Deployment Versioning", description: "Revision history and one-click rollbacks.", state: "Planned" },
      { name: "Backup & Restore", description: "Automated snapshots for LibSQL and SeaweedFS.", state: "Planned" },
      { name: "Monitoring & Metrics", description: "Real-time telemetry, health checks, and Prometheus export.", state: "Planned" },
      { name: "API Tokens & Multi-user", description: "Scoped API keys and team role-based access control.", state: "Planned" },
    ],
  },
];

function stateBadge(state: ServiceState): string {
  switch (state) {
    case "Available":
      return `<span class="v8-badge v8-badge-success">Available</span>`;
    case "Experimental":
      return `<span class="v8-badge v8-badge-warning">Experimental</span>`;
    case "Not Configured":
      return `<span class="v8-badge v8-badge-info">Not Configured</span>`;
    default:
      return `<span class="v8-badge v8-badge-neutral">Planned</span>`;
  }
}

export function renderServiceCatalogPage(hostname?: string): string {
  const sections = CATALOG_GROUPS.map((group) => {
    const cards = group.services.map((svc) => `
      <div class="v8-card" style="display:flex;flex-direction:column;justify-content:space-between;">
        <div class="v8-card-body">
          <div class="flex items-center justify-between gap-2 mb-3">
            <strong>${escapeHtml(svc.name)}</strong>
            ${stateBadge(svc.state)}
          </div>
          <p class="text-sm text-muted" style="margin:0;">${escapeHtml(svc.description)}</p>
        </div>
        <div style="padding:10px 18px;border-top:1px solid var(--border);display:flex;justify-content:flex-end;">
          ${svc.href
            ? `<a href="${svc.href}" class="v8-btn v8-btn-sm">${svc.state === "Available" ? "Open" : "Preview"} ${icon("chevron-right", 13)}</a>`
            : `<span class="text-xs text-muted">Not yet implemented</span>`}
        </div>
      </div>
    `).join("");

    return `
      <section class="mb-5">
        <div class="flex items-center gap-2 mb-3">
          ${icon(group.icon, 16)}
          <h2 style="margin:0;font-size:15px;font-weight:700;">${escapeHtml(group.title)}</h2>
        </div>
        <div class="v8-grid v8-grid-3">${cards}</div>
      </section>
    `;
  }).join("");

  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">Service Catalog</h1>
        <p class="v8-page-desc">Accurate status of currently implemented V8Box services and planned platform capabilities.</p>
      </div>
    </div>
    ${sections}
  `;

  return renderAppShell({
    title: "Service Catalog",
    activeNav: "catalog",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Service Catalog" }],
    content,
    hostname,
  });
}

export function renderCloudflareIntegrationPage(hostname?: string): string {
  const modules = [
    { name: "Account Connection", desc: "Connect a Cloudflare account for optional hybrid edge capabilities.", icon: "cloud" },
    { name: "DNS Management", desc: "Sync wildcard and project subdomains with Cloudflare DNS zones.", icon: "globe" },
    { name: "Tunnel Management", desc: "Expose local or on-premise V8Box instances securely via Cloudflare Tunnel.", icon: "shield" },
    { name: "CDN & Proxy", desc: "Configure edge caching and proxy rules in front of V8Box Pages.", icon: "layers" },
    { name: "Cache Purge", desc: "Purge edge cache automatically on Pages deployments.", icon: "refresh" },
    { name: "External R2 & D1", desc: "Optional sync or deployment targets for Cloudflare R2 and D1.", icon: "database" },
  ];

  const cards = modules.map((m) => `
    <div class="v8-card">
      <div class="v8-card-body">
        <div class="flex items-center justify-between gap-2 mb-3">
          <span class="flex items-center gap-2">${icon(m.icon, 16)}<strong>${escapeHtml(m.name)}</strong></span>
          <span class="v8-badge v8-badge-neutral">Planned</span>
        </div>
        <p class="text-sm text-muted" style="margin:0;">${escapeHtml(m.desc)}</p>
      </div>
    </div>
  `).join("");

  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">Cloudflare Integration</h1>
        <p class="v8-page-desc">Presentation preview for future hybrid Cloudflare DNS, Tunnel, and Edge integrations.</p>
      </div>
      <span class="v8-badge v8-badge-neutral">Planned · Read-Only Preview</span>
    </div>

    <div class="v8-alert v8-alert-info mb-5">
      ${icon("alert-circle", 16)}
      <span>This module is planned for a future release. No Cloudflare API tokens are requested and no external API calls are made.</span>
    </div>

    <div class="v8-grid v8-grid-3">
      ${cards}
    </div>
  `;

  return renderAppShell({
    title: "Cloudflare Integration",
    activeNav: "cloudflare",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Networking" }, { label: "Cloudflare Integration" }],
    content,
    hostname,
  });
}
