import { icon } from "./icons.ts";
import { renderAppShell, escapeHtml } from "./layout.ts";
import type { ProjectRecord } from "../core/projects.ts";
import type { CronScheduleRecord } from "../core/cron.ts";
import type { RouteRecord } from "../core/secrets.ts";
import type { DeploymentRecord } from "../core/deployments.ts";
import type { BackupManifest } from "../core/backup.ts";
import type { AuditEvent } from "../core/security.ts";
import type { TelemetryEvent } from "../core/observability.ts";
import type { WorkflowRunRecord, ContainerWorkload, AiProviderConfig, BrowserJobRecord } from "../core/advanced.ts";

export function renderProjectsPage(projects: ProjectRecord[], hostname?: string): string {
  const rows = projects.length === 0
    ? `<tr><td colspan="5"><div class="v8-empty">${icon("folder", 24)}<div class="v8-empty-title">No projects yet</div><p class="text-sm">Create a project to group workers, pages, databases, and secrets.</p></div></td></tr>`
    : projects.map((p) => `<tr>
        <td><strong>${escapeHtml(p.name)}</strong><div class="v8-mono text-xs text-muted">${escapeHtml(p.slug)}</div></td>
        <td><span class="v8-badge v8-badge-success">${escapeHtml(p.status)}</span></td>
        <td class="text-sm text-muted">${p.resources.workers.length}W · ${p.resources.pages.length}P · ${p.resources.databases.length}DB</td>
        <td class="text-sm text-muted">${escapeHtml(p.updatedAt.slice(0, 16).replace("T", " "))}</td>
        <td class="text-right"><button type="button" onclick="deleteProject('${escapeHtml(p.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete</button></td>
      </tr>`).join("");

  const content = `
    <div class="v8-page-header">
      <div><h1 class="v8-page-title">Projects</h1><p class="v8-page-desc">Organize workers, pages, databases, storage, and secrets under isolated projects.</p></div>
    </div>
    <section class="v8-card mb-5">
      <div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Create Project</h2></div>
      <div class="v8-card-body">
        <div class="v8-grid v8-grid-3" style="align-items:end;">
          <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Name</label><input id="projName" class="v8-input" placeholder="Homelab API"></div>
          <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Description</label><input id="projDesc" class="v8-input" placeholder="Optional description"></div>
          <div><button type="button" onclick="createProject()" class="v8-btn v8-btn-primary" style="width:100%;">${icon("plus", 14)}Create Project</button></div>
        </div>
      </div>
    </section>
    <section class="v8-card">
      <div class="v8-card-header"><h2 class="v8-card-title">${icon("folder", 15)}Projects (${projects.length})</h2></div>
      <div class="v8-table-wrap"><table class="v8-table"><thead><tr><th>Project</th><th>Status</th><th>Resources</th><th>Updated</th><th class="text-right">Actions</th></tr></thead><tbody>${rows}</tbody></table></div>
    </section>`;

  const scripts = `<script>
    async function createProject() {
      const name = document.getElementById('projName').value.trim();
      const description = document.getElementById('projDesc').value.trim();
      if (!name) return alert('Project name required');
      const res = await fetch('/admin/api/projects', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name, description }) });
      const data = await res.json();
      if (data.success) location.reload(); else alert(data.error);
    }
    async function deleteProject(id) {
      if (!confirm('Delete project?')) return;
      const res = await fetch('/admin/api/projects/' + id, { method: 'DELETE' });
      const data = await res.json();
      if (data.success) location.reload(); else alert(data.error);
    }
  </script>`;

  return renderAppShell({ title: "Projects", activeNav: "projects", breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Projects" }], content, scripts, hostname });
}

export function renderSimpleTablePage(options: {
  title: string;
  desc: string;
  activeNav: string;
  section: string;
  columns: string[];
  rowsHtml: string;
  emptyTitle: string;
  extraTopHtml?: string;
  scripts?: string;
  hostname?: string;
}): string {
  const ths = options.columns.map((c) => `<th>${escapeHtml(c)}</th>`).join("");
  const tbody = options.rowsHtml || `<tr><td colspan="${options.columns.length}"><div class="v8-empty"><div class="v8-empty-title">${escapeHtml(options.emptyTitle)}</div></div></td></tr>`;
  const content = `
    <div class="v8-page-header">
      <div><h1 class="v8-page-title">${escapeHtml(options.title)}</h1><p class="v8-page-desc">${escapeHtml(options.desc)}</p></div>
    </div>
    ${options.extraTopHtml || ""}
    <section class="v8-card">
      <div class="v8-card-header"><h2 class="v8-card-title">${escapeHtml(options.title)}</h2></div>
      <div class="v8-table-wrap"><table class="v8-table"><thead><tr>${ths}</tr></thead><tbody>${tbody}</tbody></table></div>
    </section>`;
  return renderAppShell({
    title: options.title,
    activeNav: options.activeNav,
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: options.section }, { label: options.title }],
    content,
    scripts: options.scripts,
    hostname: options.hostname,
  });
}

export function renderCronPage(schedules: CronScheduleRecord[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Cron Triggers",
    desc: "Persistent UTC schedules for automated Worker execution.",
    activeNav: "cron",
    section: "Compute",
    columns: ["Worker", "Schedule (UTC)", "Status", "Last Run"],
    rowsHtml: schedules.map((s) => `<tr><td class="v8-mono">${escapeHtml(s.workerName)}</td><td class="v8-mono">${escapeHtml(s.expression)}</td><td><span class="v8-badge ${s.enabled ? "v8-badge-success" : "v8-badge-neutral"}">${s.enabled ? "Enabled" : "Disabled"}</span></td><td class="text-sm text-muted">${escapeHtml(s.lastRunAt || "Never")}</td></tr>`).join(""),
    emptyTitle: "No cron triggers configured yet",
    hostname,
  });
}

export function renderKvPage(namespaces: string[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "KV Storage",
    desc: "SQLite-backed key-value namespaces with TTL expiration and prefix listing.",
    activeNav: "kv",
    section: "Storage & Databases",
    columns: ["Namespace", "Engine", "Status"],
    rowsHtml: namespaces.map((n) => `<tr><td class="v8-mono"><strong>${escapeHtml(n)}</strong></td><td>SQLite (Lite)</td><td><span class="v8-badge v8-badge-success">Active</span></td></tr>`).join(""),
    emptyTitle: "No KV namespaces created yet",
    hostname,
  });
}

export function renderDurableObjectsPage(objects: Array<{ namespace: string; objectId: string; keys: number }>, hostname?: string): string {
  return renderSimpleTablePage({
    title: "Durable Objects",
    desc: "SQLite-backed stateful actors with per-object serialized execution and alarms.",
    activeNav: "durable-objects",
    section: "Storage & Databases",
    columns: ["Namespace", "Object ID", "Stored Keys"],
    rowsHtml: objects.map((o) => `<tr><td class="v8-mono">${escapeHtml(o.namespace)}</td><td class="v8-mono">${escapeHtml(o.objectId)}</td><td>${o.keys}</td></tr>`).join(""),
    emptyTitle: "No Durable Object instances stored yet",
    hostname,
  });
}

export function renderQueuesPage(stats: Array<{ name: string; pending: number; leased: number; acked: number; dlq: number }>, hostname?: string): string {
  return renderSimpleTablePage({
    title: "Queues",
    desc: "Durable SQLite queues with visibility leases, retries, idempotency, and DLQ.",
    activeNav: "queues",
    section: "Storage & Databases",
    columns: ["Queue", "Pending", "Leased", "Acked", "DLQ"],
    rowsHtml: stats.map((q) => `<tr><td class="v8-mono"><strong>${escapeHtml(q.name)}</strong></td><td>${q.pending}</td><td>${q.leased}</td><td>${q.acked}</td><td>${q.dlq}</td></tr>`).join(""),
    emptyTitle: "No queues active yet",
    hostname,
  });
}

export function renderRoutesPage(routes: RouteRecord[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Routes & Domains",
    desc: "Custom domains and path-based routing for Workers and Pages.",
    activeNav: "routes",
    section: "Networking",
    columns: ["Hostname", "Pattern", "Target", "TLS Mode"],
    rowsHtml: routes.map((r) => `<tr><td class="v8-mono">${escapeHtml(r.hostname)}</td><td class="v8-mono">${escapeHtml(r.pattern)}</td><td>${escapeHtml(r.targetType)}: ${escapeHtml(r.targetName)}</td><td><span class="v8-badge v8-badge-neutral">${escapeHtml(r.tlsMode)}</span></td></tr>`).join(""),
    emptyTitle: "No custom routes configured yet",
    hostname,
  });
}

export function renderTokensPage(tokens: Array<{ id: string; name: string; prefix: string; scopes: string[]; createdAt: string; revokedAt?: string }>, hostname?: string): string {
  return renderSimpleTablePage({
    title: "API Tokens",
    desc: "Scoped SHA-256-hashed bearer tokens for CLI and CI/CD automation.",
    activeNav: "api-tokens",
    section: "Security",
    columns: ["Name", "Prefix", "Scopes", "Status"],
    rowsHtml: tokens.map((t) => `<tr><td><strong>${escapeHtml(t.name)}</strong></td><td class="v8-mono">${escapeHtml(t.prefix)}...</td><td class="v8-mono text-xs">${escapeHtml(t.scopes.join(", "))}</td><td><span class="v8-badge ${t.revokedAt ? "v8-badge-error" : "v8-badge-success"}">${t.revokedAt ? "Revoked" : "Active"}</span></td></tr>`).join(""),
    emptyTitle: "No API tokens created yet",
    hostname,
  });
}

export function renderSecretsPage(secrets: Array<{ projectId: string; environment: string; key: string; version: number; maskedValue: string }>, hostname?: string): string {
  return renderSimpleTablePage({
    title: "Secrets",
    desc: "AES-256-GCM encrypted secrets at rest — values are never exposed in UI or API responses.",
    activeNav: "secrets",
    section: "Security",
    columns: ["Project", "Environment", "Key", "Value", "Version"],
    rowsHtml: secrets.map((s) => `<tr><td class="v8-mono text-xs">${escapeHtml(s.projectId)}</td><td><span class="v8-badge v8-badge-info">${escapeHtml(s.environment)}</span></td><td class="v8-mono"><strong>${escapeHtml(s.key)}</strong></td><td class="v8-mono text-muted">${escapeHtml(s.maskedValue)}</td><td>v${s.version}</td></tr>`).join(""),
    emptyTitle: "No encrypted secrets stored yet",
    hostname,
  });
}

export function renderAuditPage(events: AuditEvent[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Audit Logs",
    desc: "Structured append-only administrative audit trail with automatic secret redaction.",
    activeNav: "audit-logs",
    section: "Security",
    columns: ["Timestamp", "Actor", "Action", "Resource", "Status"],
    rowsHtml: events.map((e) => `<tr><td class="v8-mono text-xs">${escapeHtml(e.timestamp)}</td><td>${escapeHtml(e.actor)}</td><td class="v8-mono text-sm">${escapeHtml(e.action)}</td><td class="v8-mono text-sm">${escapeHtml(e.resource)}</td><td><span class="v8-badge ${e.status === "success" ? "v8-badge-success" : "v8-badge-error"}">${escapeHtml(e.status)}</span></td></tr>`).join(""),
    emptyTitle: "No audit events recorded yet",
    hostname,
  });
}

export function renderObservabilityPage(summary: { totalRequests: number; errorCount: number; avgLatencyMs: number }, events: TelemetryEvent[], hostname?: string): string {
  const statsHtml = `<div class="v8-grid v8-grid-3 mb-5">
    <div class="v8-stat"><div class="v8-stat-label"><span>Recorded Requests</span></div><div class="v8-stat-value">${summary.totalRequests}</div></div>
    <div class="v8-stat"><div class="v8-stat-label"><span>Errors (4xx/5xx)</span></div><div class="v8-stat-value">${summary.errorCount}</div></div>
    <div class="v8-stat"><div class="v8-stat-label"><span>Avg Latency</span></div><div class="v8-stat-value">${summary.avgLatencyMs} ms</div></div>
  </div>`;
  return renderSimpleTablePage({
    title: "Logs & Metrics",
    desc: "Real request telemetry and Prometheus-compatible metrics (/metrics).",
    activeNav: "observability",
    section: "Observability",
    extraTopHtml: statsHtml,
    columns: ["Timestamp", "Method", "Path", "Status", "Duration"],
    rowsHtml: events.map((e) => `<tr><td class="v8-mono text-xs">${escapeHtml(e.timestamp)}</td><td class="v8-mono">${escapeHtml(e.method)}</td><td class="v8-mono text-sm">${escapeHtml(e.path)}</td><td><span class="v8-badge ${e.status < 400 ? "v8-badge-success" : "v8-badge-error"}">${e.status}</span></td><td>${e.durationMs} ms</td></tr>`).join(""),
    emptyTitle: "No telemetry events recorded yet",
    hostname,
  });
}

export function renderDeploymentsPage(deployments: DeploymentRecord[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Deployments",
    desc: "Immutable deployment versions with checksums, preview promotion, and rollback.",
    activeNav: "deployments",
    section: "Platform Management",
    columns: ["Target", "Version", "Env", "Checksum", "Status", "Created"],
    rowsHtml: deployments.map((d) => `<tr><td class="v8-mono"><strong>${escapeHtml(d.targetName)}</strong></td><td>v${d.version}</td><td><span class="v8-badge v8-badge-info">${escapeHtml(d.environment)}</span></td><td class="v8-mono text-xs">${escapeHtml(d.checksum.slice(0, 12))}</td><td><span class="v8-badge ${d.status === "active" ? "v8-badge-success" : "v8-badge-neutral"}">${escapeHtml(d.status)}</span></td><td class="text-xs text-muted">${escapeHtml(d.createdAt.slice(0, 16).replace("T", " "))}</td></tr>`).join(""),
    emptyTitle: "No versioned deployments recorded yet",
    hostname,
  });
}

export function renderBackupsPage(backups: BackupManifest[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Backup & Restore",
    desc: "Manifest-verified SHA-256 backups for private server disaster recovery.",
    activeNav: "backup",
    section: "Platform Management",
    columns: ["Backup ID", "Created", "Files", "Total Size"],
    rowsHtml: backups.map((b) => `<tr><td class="v8-mono text-sm"><strong>${escapeHtml(b.id)}</strong></td><td class="text-sm text-muted">${escapeHtml(b.createdAt.slice(0, 19).replace("T", " "))}</td><td>${b.files.length}</td><td>${(b.totalBytes / 1024).toFixed(2)} KB</td></tr>`).join(""),
    emptyTitle: "No backups created yet",
    hostname,
  });
}

export function renderWorkflowsPage(runs: WorkflowRunRecord[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Workflows",
    desc: "Durable multi-step execution pipelines with persisted step outputs.",
    activeNav: "workflows",
    section: "Compute",
    columns: ["Workflow", "Steps", "Status", "Updated"],
    rowsHtml: runs.map((r) => `<tr><td class="v8-mono"><strong>${escapeHtml(r.name)}</strong></td><td>${r.steps.length} steps</td><td><span class="v8-badge ${r.status === "completed" ? "v8-badge-success" : "v8-badge-info"}">${escapeHtml(r.status)}</span></td><td class="text-xs text-muted">${escapeHtml(r.updatedAt.slice(0, 19).replace("T", " "))}</td></tr>`).join(""),
    emptyTitle: "No workflow runs recorded yet",
    hostname,
  });
}

export function renderContainersPage(items: ContainerWorkload[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Containers",
    desc: "Optional container workload definitions for sidecars and long-running services.",
    activeNav: "containers",
    section: "Compute",
    columns: ["Name", "Image", "Port", "Status"],
    rowsHtml: items.map((c) => `<tr><td><strong>${escapeHtml(c.name)}</strong></td><td class="v8-mono text-sm">${escapeHtml(c.image)}</td><td class="v8-mono">${c.port}</td><td><span class="v8-badge v8-badge-neutral">${escapeHtml(c.status)}</span></td></tr>`).join(""),
    emptyTitle: "No container workloads registered yet",
    hostname,
  });
}

export function renderVectorPage(namespaces: Array<{ namespace: string; count: number }>, hostname?: string): string {
  return renderSimpleTablePage({
    title: "Vector Database",
    desc: "Local cosine-similarity vector index for RAG and semantic search.",
    activeNav: "vector",
    section: "Storage & Databases",
    columns: ["Namespace", "Vectors", "Metric"],
    rowsHtml: namespaces.map((n) => `<tr><td class="v8-mono"><strong>${escapeHtml(n.namespace)}</strong></td><td>${n.count}</td><td>Cosine Similarity</td></tr>`).join(""),
    emptyTitle: "No vector namespaces indexed yet",
    hostname,
  });
}

export function renderAiGatewayPage(providers: AiProviderConfig[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "AI Gateway",
    desc: "Configure local Ollama, llama.cpp, or OpenAI-compatible LLM endpoints.",
    activeNav: "ai-gateway",
    section: "AI & Automation",
    columns: ["Name", "Provider", "Endpoint", "Default Model", "Status"],
    rowsHtml: providers.map((p) => `<tr><td><strong>${escapeHtml(p.name)}</strong></td><td><span class="v8-badge v8-badge-info">${escapeHtml(p.provider)}</span></td><td class="v8-mono text-sm">${escapeHtml(p.endpoint)}</td><td class="v8-mono text-sm">${escapeHtml(p.defaultModel)}</td><td><span class="v8-badge ${p.enabled ? "v8-badge-success" : "v8-badge-neutral"}">${p.enabled ? "Enabled" : "Disabled"}</span></td></tr>`).join(""),
    emptyTitle: "No AI providers configured yet",
    hostname,
  });
}

export function renderWorkersAiPage(providers: AiProviderConfig[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Workers AI",
    desc: "Serverless inference endpoints backed by configured local or remote AI Gateway providers.",
    activeNav: "workers-ai",
    section: "AI & Automation",
    columns: ["Model", "Provider", "Endpoint"],
    rowsHtml: providers.map((p) => `<tr><td class="v8-mono"><strong>${escapeHtml(p.defaultModel)}</strong></td><td>${escapeHtml(p.name)}</td><td class="v8-mono text-sm">${escapeHtml(p.endpoint)}</td></tr>`).join(""),
    emptyTitle: "Configure an AI Gateway provider to enable Workers AI models",
    hostname,
  });
}

export function renderBrowserAutomationPage(jobs: BrowserJobRecord[], hostname?: string): string {
  return renderSimpleTablePage({
    title: "Browser Automation",
    desc: "Optional headless browser job queue (Playwright / CDP) for screenshots, PDFs, and scraping.",
    activeNav: "browser-auto",
    section: "AI & Automation",
    columns: ["URL", "Action", "Status", "Created"],
    rowsHtml: jobs.map((j) => `<tr><td class="v8-mono text-sm">${escapeHtml(j.url)}</td><td><span class="v8-badge v8-badge-info">${escapeHtml(j.action)}</span></td><td><span class="v8-badge v8-badge-neutral">${escapeHtml(j.status)}</span></td><td class="text-xs text-muted">${escapeHtml(j.createdAt.slice(0, 19).replace("T", " "))}</td></tr>`).join(""),
    emptyTitle: "No browser automation jobs queued yet",
    hostname,
  });
}
