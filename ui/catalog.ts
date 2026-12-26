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
      { name: "Workers", description: "Serverless TypeScript functions on Deno V8 / Workerd adapter with injected db, cache, and s3.", state: "Available", href: "/admin/workers" },
      { name: "Pages", description: "Static website hosting with ZIP auto-extraction, asset manifests, _headers, and _redirects.", state: "Available", href: "/admin/pages" },
      { name: "Cron Triggers", description: "Persistent UTC schedules for automated Worker execution with overlap prevention.", state: "Available", href: "/admin/cron" },
      { name: "Workflows", description: "Durable multi-step execution pipelines with persisted step outputs.", state: "Available", href: "/admin/workflows" },
      { name: "Containers", description: "Containerized workload definitions and sidecar registry.", state: "Available", href: "/admin/containers" },
    ],
  },
  {
    title: "Data",
    icon: "database",
    services: [
      { name: "SQL Database (LibSQL / D1)", description: "SQLite-compatible relational database with logical namespaces, D1 API, and SQL explorer.", state: "Available", href: "/admin/database" },
      { name: "Object Storage (S3 / R2)", description: "SeaweedFS S3-compatible and Local R2 bucket/object management.", state: "Available", href: "/admin/s3" },
      { name: "KV Storage", description: "SQLite-backed key-value namespaces with TTL expiration and prefix listing.", state: "Available", href: "/admin/kv" },
      { name: "Durable Objects", description: "SQLite-backed stateful actors with serialized per-object execution and alarms.", state: "Available", href: "/admin/durable-objects" },
      { name: "Queues", description: "Durable SQLite queues with visibility leases, backoff retries, idempotency, and DLQ.", state: "Available", href: "/admin/queues" },
      { name: "Vector Database", description: "Local cosine-similarity vector index for RAG and semantic search.", state: "Available", href: "/admin/vector" },
    ],
  },
  {
    title: "AI",
    icon: "sparkles",
    services: [
      { name: "AI Gateway", description: "Unified LLM gateway for Cloudflare, OpenRouter, YetaAI, Gemini, Anthropic, OpenAI, and Ollama with encrypted API keys.", state: "Available", href: "/admin/ai-gateway" },
      { name: "Workers AI", description: "Manage AI models (CRUD) and run live inference via configured AI Gateway providers.", state: "Available", href: "/admin/workers-ai" },
      { name: "Browser Automation", description: "Headless browser job queue (Playwright / CDP) for screenshots, PDFs, and scraping.", state: "Available", href: "/admin/browser" },
    ],
  },
  {
    title: "Network & Security",
    icon: "shield",
    services: [
      { name: "Custom Domains & Routes", description: "Custom hostnames, path-based routing, and local/Caddy/Cloudflare TLS modes.", state: "Available", href: "/admin/routes" },
      { name: "Cloudflare Integration", description: "Optional Cloudflare deployment modes, Account/Zone config, and live token verification.", state: "Available", href: "/admin/cloudflare" },
      { name: "Users & RBAC", description: "Multi-user username/password authentication, roles, and workspace isolation.", state: "Available", href: "/admin/users" },
      { name: "Secrets (AES-256-GCM)", description: "Encrypted per-project secrets at rest with UI masking and rotation.", state: "Available", href: "/admin/secrets" },
      { name: "API Tokens & Audit Logs", description: "Scoped SHA-256 bearer tokens, login rate limiting, and redacted audit trail.", state: "Available", href: "/admin/tokens" },
    ],
  },
  {
    title: "Platform",
    icon: "layers",
    services: [
      { name: "Projects", description: "Project-scoped resource organization and ownership enforcement.", state: "Available", href: "/admin/projects" },
      { name: "Deployment Versioning & Rollback", description: "Immutable deployment artifacts, SHA-256 checksums, and atomic rollback.", state: "Available", href: "/admin/deployments" },
      { name: "Backup & Restore", description: "Manifest-verified SHA-256 backups and isolated restore.", state: "Available", href: "/admin/backups" },
      { name: "Observability & Metrics", description: "Structured request telemetry, error tracking, and Prometheus /metrics.", state: "Available", href: "/admin/observability" },
      { name: "Git Deployment", description: "HMAC-SHA256 authenticated /webhook/git endpoint for automated git pull.", state: "Available", href: "/admin/audit" },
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
          <label><input type="checkbox" id="cfPersist"> Save verified token encrypted (optional)</label><br><button type="button" onclick="verifyCfToken()" class="v8-btn v8-btn-secondary">${icon("check", 14)}Verify Token</button>
          <div id="cfVerifyMsg" class="mt-3"></div>
          <div class="flex gap-2 mt-3"><button type="button" class="v8-btn" onclick="readCf('accounts')">Accounts</button><button type="button" class="v8-btn" onclick="readCf('zones')">Zones</button><button type="button" class="v8-btn" onclick="readCf('dns')">DNS records</button></div><pre id="cfInventory" class="v8-mono text-xs"></pre>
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
    async function readCf(resource) {
      const out=document.getElementById('cfInventory');
      try { const d=await fetch('/admin/api/cloudflare/inventory/'+resource).then(r=>r.json());out.textContent=JSON.stringify(d,null,2); }
      catch(e){out.textContent=String(e);}
    }
    async function verifyCfToken() {
      const token = document.getElementById('cfToken').value.trim();
      if (!token) return alert('Enter a token to verify');
      const res = await fetch('/admin/api/cloudflare/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, persist: document.getElementById("cfPersist").checked })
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
