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

export function renderCloudflareIntegrationPage(
  hostname?: string,
  cfConfig?: { enabled: boolean; mode: string; accountId?: string; zoneId?: string; hasToken: boolean },
  workerdStatus?: string,
): string {
  const cfg = cfConfig || { enabled: false, mode: "standalone-local", hasToken: false };
  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">Cloudflare Integration & Workerd Runtime</h1>
        <p class="v8-page-desc">Configure optional Cloudflare API integration and inspect Workerd runtime status.</p>
      </div>
      <div class="flex gap-2">
        <span class="v8-badge ${cfg.enabled ? "v8-badge-success" : "v8-badge-neutral"}">CF: ${escapeHtml(cfg.mode)}</span>
        <span class="v8-badge v8-badge-info">Workerd: ${escapeHtml(workerdStatus || "checked via API")}</span>
      </div>
    </div>

    <div class="v8-grid v8-grid-2 mb-5">
      <section class="v8-card">
        <div class="v8-card-header"><h2 class="v8-card-title">${icon("cloud", 15)}Cloudflare Deployment Mode</h2></div>
        <div class="v8-card-body">
          <div class="v8-field">
            <label class="v8-label">Mode</label>
            <select id="cfMode" class="v8-select">
              <option value="standalone-local" ${cfg.mode === "standalone-local" ? "selected" : ""}>Standalone Local (No Cloudflare)</option>
              <option value="local-with-cloudflare" ${cfg.mode === "local-with-cloudflare" ? "selected" : ""}>Local + Cloudflare DNS/CDN/Tunnel</option>
              <option value="cloudflare-native" ${cfg.mode === "cloudflare-native" ? "selected" : ""}>Cloudflare-Native Deploy Target</option>
            </select>
          </div>
          <div class="v8-field"><label class="v8-label">Account ID (optional)</label><input id="cfAccountId" class="v8-input v8-mono" value="${escapeHtml(cfg.accountId || "")}" placeholder="e.g. 023e105f4ecef8ad9ca31a8372d0c353"></div>
          <div class="v8-field"><label class="v8-label">Zone ID (optional)</label><input id="cfZoneId" class="v8-input v8-mono" value="${escapeHtml(cfg.zoneId || "")}" placeholder="e.g. 9a7806061c88ada191ed06f989cc3dac"></div>
          <button type="button" onclick="saveCfConfig()" class="v8-btn v8-btn-primary">${icon("save", 14)}Save Configuration</button>
          <div id="cfMsg" class="mt-3"></div>
        </div>
      </section>

      <section class="v8-card">
        <div class="v8-card-header"><h2 class="v8-card-title">${icon("shield", 15)}Verify Cloudflare API Token</h2></div>
        <div class="v8-card-body">
          <p class="text-sm text-muted mb-3">Test a scoped Cloudflare API token against Cloudflare's verify endpoint. Tokens are never logged or exposed in UI responses.</p>
          <div class="v8-field"><label class="v8-label">API Token (for verification)</label><input id="cfToken" type="password" class="v8-input v8-mono" placeholder="Paste scoped Cloudflare API token"></div>
          <button type="button" onclick="verifyCfToken()" class="v8-btn v8-btn-secondary">${icon("check", 14)}Verify Token</button>
          <div id="cfVerifyMsg" class="mt-3"></div>
        </div>
      </section>
    </div>
  `;

  const scripts = `<script>
    async function saveCfConfig() {
      const mode = document.getElementById('cfMode').value;
      const accountId = document.getElementById('cfAccountId').value.trim();
      const zoneId = document.getElementById('cfZoneId').value.trim();
      const res = await fetch('/admin/api/cloudflare/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: mode !== 'standalone-local', mode, accountId, zoneId })
      });
      const data = await res.json();
      document.getElementById('cfMsg').innerHTML = data.success
        ? '<div class="v8-alert v8-alert-success">Configuration saved.</div>'
        : '<div class="v8-alert v8-alert-error">' + data.error + '</div>';
    }
    async function verifyCfToken() {
      const token = document.getElementById('cfToken').value.trim();
      if (!token) return alert('Enter a token to verify');
      const res = await fetch('/admin/api/cloudflare/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token })
      });
      const data = await res.json();
      document.getElementById('cfVerifyMsg').innerHTML = data.success
        ? '<div class="v8-alert v8-alert-success">Token valid (' + (data.data?.status || 'active') + ')</div>'
        : '<div class="v8-alert v8-alert-error">' + (data.error || 'Verification failed') + '</div>';
    }
  </script>`;

  return renderAppShell({
    title: "Cloudflare Integration",
    activeNav: "cloudflare",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Networking" }, { label: "Cloudflare Integration" }],
    content,
    scripts,
    hostname,
  });
}
