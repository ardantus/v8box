import { V8BOX_FAVICON_DATA_URI, v8boxLogoSvg, icon } from "./icons.ts";
import { V8BOX_STYLES } from "./styles.ts";
import { renderAppShell, escapeHtml, THEME_INIT_SCRIPT } from "./layout.ts";
import type { PageProject, S3Object, S3Bucket } from "../types.ts";

export interface WorkerListItem {
  name: string;
  size: number;
  modified?: string;
  hits?: number;
  wave?: number[];
}

function renderMiniWaveSvg(wave?: number[], hits = 0): string {
  const ptsArr = wave && wave.length >= 2 ? wave : [0, 0, 0, 0, 0, 0, 0, 0];
  const maxVal = Math.max(1, ...ptsArr);
  const pts = ptsArr.map((v, i) => `${Math.round((i / (ptsArr.length - 1)) * 84)},${Math.round(22 - (v / maxVal) * 18)}`).join(" ");
  return `<div class="flex items-center gap-2">
    <svg viewBox="0 0 84 24" width="84" height="24" style="display:block;flex-shrink:0;">
      <polygon points="0,24 ${pts} 84,24" fill="rgba(59,130,246,0.18)"/>
      <polyline points="${pts}" fill="none" stroke="#3b82f6" stroke-width="1.8" stroke-linejoin="round"/>
    </svg>
    <span class="v8-mono text-xs text-muted">${hits} req</span>
  </div>`;
}

export interface DashboardData {
  workers: WorkerListItem[];
  pagesCount: number;
  databasesCount: number | null;
  bucketsCount: number | null;
  recentLogs: { worker: string; line: string }[];
  services: {
    name: string;
    engine: string;
    endpoint: string;
    status: "Configured" | "Connected" | "Not Connected" | "Not Configured";
  }[];
  workerBaseUrl: string;
  hostname?: string;
}

// ============================================================================
// 1. LOGIN PAGE
// ============================================================================

export function renderLoginPage(error?: string, hostname?: string): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sign In — V8Box</title>
  <meta name="description" content="Sign in to V8Box Developer Platform — Your Cloud. Your Infrastructure.">
  <link rel="icon" type="image/svg+xml" href="${V8BOX_FAVICON_DATA_URI}">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <script>${THEME_INIT_SCRIPT}</script>
  <style>
    ${V8BOX_STYLES}
    .v8-auth-page {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: var(--bg-app);
    }
    .v8-auth-card {
      width: 100%;
      max-width: 400px;
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      box-shadow: var(--shadow-md);
      padding: 28px;
    }
    .v8-auth-brand {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 18px;
    }
    .v8-auth-title {
      margin: 0;
      font-size: 18px;
      font-weight: 700;
      letter-spacing: -0.02em;
    }
    .v8-auth-sub {
      margin: 2px 0 0;
      font-size: 12.5px;
      color: var(--text-secondary);
    }
    .v8-pass-wrap {
      position: relative;
    }
    .v8-pass-wrap .v8-input {
      padding-right: 40px;
    }
    .v8-pass-toggle {
      position: absolute;
      right: 6px;
      top: 50%;
      transform: translateY(-50%);
      background: transparent;
      border: none;
      color: var(--text-secondary);
      cursor: pointer;
      padding: 5px;
      border-radius: 4px;
      display: inline-flex;
      align-items: center;
      justify-content: center;
    }
    .v8-pass-toggle:hover {
      color: var(--text-primary);
      background: var(--bg-subtle);
    }
    .v8-auth-footer {
      margin-top: 18px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      font-size: 12px;
      color: var(--text-secondary);
      width: 100%;
      max-width: 400px;
    }
  </style>
</head>
<body>
  <div class="v8-auth-page">
    <div class="v8-auth-card">
      <div class="v8-auth-brand">
        ${v8boxLogoSvg(36)}
        <div>
          <h1 class="v8-auth-title">V8Box</h1>
          <p class="v8-auth-sub">Your Cloud. Your Infrastructure.</p>
        </div>
      </div>

      <p class="text-sm text-muted mb-4">Sign in with your administrator password to manage workers, pages, databases, and object storage.</p>

      ${error ? `<div class="v8-alert v8-alert-error mb-4" role="alert">${icon("alert-circle", 16)}<span>${escapeHtml(error)}</span></div>` : ""}

      <form method="POST" action="/admin/login" id="loginForm" onsubmit="handleLoginSubmit()">
        <div class="v8-field">
          <label for="username" class="v8-label">Username</label>
          <input type="text" id="username" name="username" class="v8-input" value="admin" placeholder="admin" required autocomplete="username">
        </div>
        <div class="v8-field">
          <label for="password" class="v8-label">Password</label>
          <div class="v8-pass-wrap">
            <input type="password" id="password" name="password" class="v8-input" placeholder="Enter password" required autocomplete="current-password" autofocus>
            <button type="button" class="v8-pass-toggle" onclick="togglePassword()" aria-label="Toggle password visibility" title="Show or hide password">
              <span id="eyeShow">${icon("eye", 16)}</span>
              <span id="eyeHide" style="display:none">${icon("eye-off", 16)}</span>
            </button>
          </div>
        </div>

        <button type="submit" id="loginSubmitBtn" class="v8-btn v8-btn-primary" style="width:100%">
          ${icon("lock", 15)}
          <span id="loginBtnText">Sign in to V8Box</span>
        </button>
      </form>
    </div>

    <div class="v8-auth-footer">
      <span>${hostname ? `Host: <span class="v8-mono">${escapeHtml(hostname)}</span>` : "Self-Hosted Control Plane"}</span>
      <button type="button" class="v8-btn v8-btn-ghost v8-btn-sm" onclick="toggleAuthTheme()">
        ${icon("sun", 14)}
        <span>Theme</span>
      </button>
    </div>
  </div>

  <script>
    function togglePassword() {
      var input = document.getElementById('password');
      var show = document.getElementById('eyeShow');
      var hide = document.getElementById('eyeHide');
      if (input.type === 'password') {
        input.type = 'text';
        show.style.display = 'none';
        hide.style.display = 'inline-flex';
      } else {
        input.type = 'password';
        show.style.display = 'inline-flex';
        hide.style.display = 'none';
      }
    }

    function handleLoginSubmit() {
      var btn = document.getElementById('loginSubmitBtn');
      var txt = document.getElementById('loginBtnText');
      if (btn && txt) {
        btn.disabled = true;
        txt.textContent = 'Signing in...';
      }
    }

    function toggleAuthTheme() {
      var isDark = document.documentElement.classList.toggle('dark');
      try { localStorage.setItem('v8box-theme', isDark ? 'dark' : 'light'); } catch (e) {}
    }
  </script>
</body>
</html>`;
}

// ============================================================================
// 2. MAIN DASHBOARD OVERVIEW
// ============================================================================

export function renderDashboardOverviewPage(data: DashboardData): string {
  const serviceRows = data.services.map((svc) => {
    const badgeClass =
      svc.status === "Connected" || svc.status === "Configured"
        ? "v8-badge-success"
        : svc.status === "Not Connected"
        ? "v8-badge-error"
        : "v8-badge-neutral";
    return `<tr>
      <td><strong>${escapeHtml(svc.name)}</strong></td>
      <td class="text-muted">${escapeHtml(svc.engine)}</td>
      <td class="v8-mono text-sm">${escapeHtml(svc.endpoint)}</td>
      <td class="text-right"><span class="v8-badge ${badgeClass}">${escapeHtml(svc.status)}</span></td>
    </tr>`;
  }).join("");

  const workerRows = data.workers.length === 0
    ? `<tr><td colspan="4"><div class="v8-empty">${icon("cpu", 24)}<div class="v8-empty-title">No workers deployed</div><p class="text-sm">Create your first TypeScript worker to run serverless functions.</p><a href="/admin/worker/new.ts" class="v8-btn v8-btn-primary v8-btn-sm mt-2">${icon("plus", 14)}New Worker</a></div></td></tr>`
    : data.workers.slice(0, 6).map((w) => {
        const funcName = w.name.replace(/\.ts$/, "");
        const endpoint = `${data.workerBaseUrl}/run/${funcName}`;
        return `<tr>
          <td class="v8-mono"><strong>${escapeHtml(w.name)}</strong></td>
          <td class="v8-mono text-sm text-muted">${escapeHtml(endpoint)}</td>
          <td>${(w.size / 1024).toFixed(2)} KB</td>
          <td class="text-right">
            <a href="/admin/worker/${encodeURIComponent(w.name)}" class="v8-btn v8-btn-sm">${icon("edit", 13)}Edit</a>
          </td>
        </tr>`;
      }).join("");

  const logRows = data.recentLogs.length === 0
    ? `<div class="v8-empty">${icon("terminal", 22)}<div class="v8-empty-title">No execution logs available</div><p class="text-sm">Run a worker to see recent execution logs here.</p></div>`
    : `<div class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:12px 14px;border-radius:var(--radius-sm);max-height:260px;overflow-y:auto;">
        ${data.recentLogs.map((entry) => `<div style="margin-bottom:4px;"><span style="color:#818CF8">[${escapeHtml(entry.worker)}]</span> ${escapeHtml(entry.line)}</div>`).join("")}
      </div>`;

  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">Infrastructure Overview</h1>
        <p class="v8-page-desc">Self-hosted serverless control plane — Your Cloud. Your Infrastructure.</p>
      </div>
      <div class="flex items-center gap-2 flex-wrap">
        <a href="/admin/worker/new.ts" class="v8-btn v8-btn-primary">${icon("plus", 15)}New Worker</a>
        <a href="/admin/pages" class="v8-btn">${icon("upload", 15)}Deploy Pages</a>
        <a href="/admin/catalog" class="v8-btn">${icon("grid", 15)}Service Catalog</a>
      </div>
    </div>

    <div class="v8-grid v8-grid-4 mb-5">
      <a href="/admin/workers" class="v8-stat">
        <div class="v8-stat-label"><span>Workers</span>${icon("cpu", 16)}</div>
        <div class="v8-stat-value">${data.workers.length}</div>
        <div class="v8-stat-meta">Deno V8 functions</div>
      </a>
      <a href="/admin/pages" class="v8-stat">
        <div class="v8-stat-label"><span>Pages Projects</span>${icon("globe", 16)}</div>
        <div class="v8-stat-value">${data.pagesCount}</div>
        <div class="v8-stat-meta">Static web deployments</div>
      </a>
      <a href="/admin/database" class="v8-stat">
        <div class="v8-stat-label"><span>SQL Databases</span>${icon("database", 16)}</div>
        <div class="v8-stat-value">${data.databasesCount !== null ? data.databasesCount : "Not Available"}</div>
        <div class="v8-stat-meta">LibSQL namespaces</div>
      </a>
      <a href="/admin/s3" class="v8-stat">
        <div class="v8-stat-label"><span>Storage Buckets</span>${icon("hard-drive", 16)}</div>
        <div class="v8-stat-value">${data.bucketsCount !== null ? data.bucketsCount : "Not Available"}</div>
        <div class="v8-stat-meta">SeaweedFS S3 buckets</div>
      </a>
    </div>

    <div class="v8-grid v8-grid-2 mb-5">
      <section class="v8-card">
        <div class="v8-card-header">
          <h2 class="v8-card-title">${icon("server", 16)}Service Overview</h2>
          <span class="v8-badge v8-badge-neutral">Live Config</span>
        </div>
        <div class="v8-table-wrap">
          <table class="v8-table">
            <thead>
              <tr>
                <th>Service</th>
                <th>Engine</th>
                <th>Endpoint</th>
                <th class="text-right">State</th>
              </tr>
            </thead>
            <tbody>${serviceRows}</tbody>
          </table>
        </div>
      </section>

      <section class="v8-card">
        <div class="v8-card-header">
          <h2 class="v8-card-title">${icon("terminal", 16)}Recent Worker Execution Logs</h2>
          <span class="v8-badge v8-badge-neutral">From ./logs</span>
        </div>
        <div class="v8-card-body">
          ${logRows}
        </div>
      </section>
    </div>

    <section class="v8-card">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("cpu", 16)}Workers</h2>
        <a href="/admin/workers" class="v8-btn v8-btn-sm">View all workers</a>
      </div>
      <div class="v8-table-wrap">
        <table class="v8-table">
          <thead>
            <tr>
              <th>Worker Name</th>
              <th>Endpoint</th>
              <th>Size</th>
              <th class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>${workerRows}</tbody>
        </table>
      </div>
    </section>
  `;

  return renderAppShell({
    title: "Dashboard",
    activeNav: "dashboard",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Dashboard" }],
    content,
    hostname: data.hostname,
  });
}

// ============================================================================
// 3. WORKERS LIST PAGE
// ============================================================================

export function renderWorkersListPage(workers: WorkerListItem[], workerBaseUrl: string, hostname?: string): string {
  const rows = workers.length === 0
    ? `<tr><td colspan="6"><div class="v8-empty">${icon("cpu", 26)}<div class="v8-empty-title">No workers found</div><p class="text-sm">Create your first worker function to get started.</p></div></td></tr>`
    : workers.map((w) => {
        const funcName = w.name.replace(/\.ts$/, "");
        const endpoint = `${workerBaseUrl}/run/${funcName}`;
        return `<tr>
          <td>
            <a href="/admin/worker/${encodeURIComponent(w.name)}" class="v8-mono" style="font-weight:600;color:var(--brand-indigo);">${escapeHtml(w.name)}</a>
          </td>
          <td class="v8-mono text-sm text-muted">${escapeHtml(endpoint)}</td>
          <td>${renderMiniWaveSvg(w.wave, w.hits ?? 0)}</td>
          <td><span class="v8-badge v8-badge-success">Active</span></td>
          <td class="text-sm text-muted">${(w.size / 1024).toFixed(2)} KB${w.modified ? ` · ${escapeHtml(w.modified)}` : ""}</td>
          <td class="text-right">
            <div class="flex items-center gap-2" style="justify-content:flex-end;">
              <a href="/admin/worker/${encodeURIComponent(w.name)}" class="v8-btn v8-btn-sm" title="Open & test worker inline">${icon("play", 13)}Test / Edit</a>
              <button type="button" onclick="deleteWorker('${escapeHtml(w.name)}')" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete</button>
            </div>
          </td>
        </tr>`;
      }).join("");

  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">Workers</h1>
        <p class="v8-page-desc">Serverless TypeScript functions executed on the Deno V8 runtime.</p>
      </div>
      <div class="flex items-center gap-2">
        <a href="/admin/worker/new.ts" class="v8-btn v8-btn-primary">${icon("plus", 15)}New Worker</a>
      </div>
    </div>

    <section class="v8-card">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("cpu", 16)}Deployed Workers (${workers.length})</h2>
      </div>
      <div class="v8-table-wrap">
        <table class="v8-table">
          <thead>
            <tr>
              <th>Worker Name</th>
              <th>Endpoint</th>
              <th>Traffic</th>
              <th>Status</th>
              <th>File Info</th>
              <th class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </section>
  `;

  const scripts = `<script>
    async function deleteWorker(name) {
      if (!confirm('Delete worker: ' + name + '?')) return;
      try {
        const res = await fetch('/admin/worker/' + name, { method: 'DELETE' });
        const data = await res.json();
        if (data.success) {
          showToast('Worker deleted: ' + name, 'success');
          location.reload();
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }
  </script>`;

  return renderAppShell({
    title: "Workers",
    activeNav: "workers",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Compute" }, { label: "Workers" }],
    content,
    scripts,
    hostname,
  });
}

// ============================================================================
// 4. WORKER DETAIL / CODE EDITOR PAGE
// ============================================================================

export function renderWorkerEditorPage(
  name: string,
  code: string,
  logs: string[],
  isLocalhostMode: boolean,
  domain: string,
  port: number,
  hostname?: string,
): string {
  const funcName = name.replace(/\.ts$/, "");
  const endpointDisplay = isLocalhostMode
    ? `http://localhost:${port}/run/${funcName}`
    : `http://api.${domain}:${port}/run/${funcName}`;

  const escapedCode = escapeHtml(code);
  const lineCount = Math.max(code.split("\n").length, 20);
  const lineNumbers = Array.from({ length: lineCount }, (_, i) => i + 1).join("\n");

  // Compute real execution metrics from actual ./logs/<func>.log lines
  let totalRuns = 0, successRuns = 0, errorRuns = 0, totalDuration = 0;
  for (const line of logs) {
    totalRuns++;
    if (line.includes("SUCCESS")) successRuns++;
    else if (line.includes("ERROR")) errorRuns++;
    const m = line.match(/Duration:\s*(\d+)ms/);
    if (m) totalDuration += Number(m[1]);
  }
  const avgDuration = totalRuns > 0 ? Math.round(totalDuration / totalRuns) : 0;
  const successRate = totalRuns > 0 ? `${Math.round((successRuns / totalRuns) * 100)}%` : "N/A";

  const content = `
    <div class="v8-page-header">
      <div>
        <div class="flex items-center gap-2 mb-3">
          <a href="/admin/workers" class="v8-btn v8-btn-ghost v8-btn-sm">${icon("arrow-left", 14)}Workers</a>
        </div>
        <div class="flex items-center gap-2 flex-wrap">
          <input id="workerNameInput" type="text" value="${escapeHtml(name.replace(/\.ts$/, ""))}" placeholder="worker-name" class="v8-input v8-mono" style="max-width:260px;font-size:1.1rem;font-weight:700;" oninput="updateWorkerNamePreview()" />
          <span class="v8-mono text-sm" style="color:var(--text-muted);">.ts</span>
        </div>
        <p class="v8-page-desc">Endpoint: <span id="workerEndpointDisplay" class="v8-mono">${escapeHtml(endpointDisplay)}</span></p>
      </div>
      <div class="flex items-center gap-2 flex-wrap">
        <button type="button" onclick="copyCode()" class="v8-btn">${icon("copy", 14)}Copy Code</button>
        <button type="button" onclick="switchWorkerTab('test')" class="v8-btn v8-btn-secondary">${icon("play", 14)}Test Runner</button>
        <button type="button" onclick="saveCode()" class="v8-btn v8-btn-primary">${icon("save", 14)}Save Worker</button>
      </div>
    </div>

    <div class="v8-grid v8-grid-4 mb-5">
      <div class="v8-stat"><div class="v8-stat-label"><span>Recorded Runs</span>${icon("activity", 15)}</div><div class="v8-stat-value">${totalRuns}</div><div class="v8-stat-meta">From last 50 logs</div></div>
      <div class="v8-stat"><div class="v8-stat-label"><span>Success Rate</span>${icon("check", 15)}</div><div class="v8-stat-value">${successRate}</div><div class="v8-stat-meta">${successRuns} ok · ${errorRuns} err</div></div>
      <div class="v8-stat"><div class="v8-stat-label"><span>Avg Latency</span>${icon("clock", 15)}</div><div class="v8-stat-value">${totalRuns > 0 ? `${avgDuration} ms` : "N/A"}</div><div class="v8-stat-meta">Measured execution time</div></div>
      <div class="v8-stat"><div class="v8-stat-label"><span>Code Size</span>${icon("file-code", 15)}</div><div class="v8-stat-value">${(code.length / 1024).toFixed(2)} KB</div><div class="v8-stat-meta">${code.split("\n").length} lines</div></div>
    </div>

    <div class="v8-tabs" role="tablist">
      <button type="button" class="v8-tab active" data-tab="editor" onclick="switchWorkerTab('editor')">${icon("file-code", 14)}Code Editor</button>
      <button type="button" class="v8-tab" data-tab="test" onclick="switchWorkerTab('test')">${icon("play", 14)}Test Request</button>
      <button type="button" class="v8-tab" data-tab="overview" onclick="switchWorkerTab('overview')">${icon("layout-dashboard", 14)}Overview</button>
      <button type="button" class="v8-tab" data-tab="logs" onclick="switchWorkerTab('logs')">${icon("terminal", 14)}Logs (${logs.length})</button>
      <button type="button" class="v8-tab" data-tab="settings" onclick="switchWorkerTab('settings')">${icon("settings", 14)}Settings</button>
      <a href="/admin/deployments" class="v8-tab">${icon("upload", 14)}Deployments</a>
      <a href="/admin/secrets" class="v8-tab">${icon("shield", 14)}Secrets</a>
      <a href="/admin/cron" class="v8-tab">${icon("clock", 14)}Cron Triggers</a>
      <a href="/admin/routes" class="v8-tab">${icon("globe", 14)}Routes</a>
    </div>

    <div id="message" class="mb-4"></div>

    <div id="tab-test" class="worker-tab-panel" style="display:none;">
      <div class="v8-grid v8-grid-2">
        <div class="v8-card">
          <div class="v8-card-header"><h3 class="v8-card-title">${icon("play", 15)}Request Options (Inline — No New Tab)</h3></div>
          <div class="v8-card-body">
            <div class="v8-grid v8-grid-3 mb-3">
              <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Method</label><select id="testMethod" class="v8-select"><option value="GET">GET</option><option value="POST">POST</option><option value="PUT">PUT</option><option value="DELETE">DELETE</option></select></div>
              <div class="v8-field" style="margin-bottom:0;grid-column:span 2;"><label class="v8-label">Query Params (e.g. query=SELECT 1 AS ok)</label><input id="testQuery" class="v8-input v8-mono" placeholder="key=value&foo=bar"></div>
            </div>
            <div class="v8-field">
              <label class="v8-label">JSON Body (for POST / PUT)</label>
              <textarea id="testBody" rows="4" class="v8-textarea v8-textarea-code" placeholder='{"name":"v8box"}'></textarea>
            </div>
            <div class="v8-field">
              <label class="v8-label">Custom Headers (JSON, optional)</label>
              <input id="testHeaders" class="v8-input v8-mono" placeholder='{"X-Custom":"1"}'>
            </div>
            <button type="button" id="runTestBtn" onclick="testWorker()" class="v8-btn v8-btn-primary">${icon("play", 14)}Send Request</button>
          </div>
        </div>
        <div class="v8-card">
          <div class="v8-card-header">
            <h3 class="v8-card-title">${icon("terminal", 15)}Response & Metrics</h3>
            <div id="testMeta" class="flex gap-2"></div>
          </div>
          <div class="v8-card-body">
            <pre id="testOutput" class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:14px;border-radius:var(--radius-sm);min-height:260px;max-height:420px;overflow:auto;margin:0;">Click "Send Request" to execute the worker inline and inspect status, latency, and response body.</pre>
          </div>
        </div>
      </div>
    </div>

    <div id="tab-editor" class="worker-tab-panel">
      <div class="v8-card">
        <div class="v8-card-header">
          <div class="flex items-center gap-2">
            ${icon("file-code", 15)}
            <span class="v8-mono text-sm">functions/${escapeHtml(name)}</span>
          </div>
          <span class="text-xs text-muted">TypeScript · Deno V8 · Ctrl+S to save</span>
        </div>
        <div class="v8-card-body" style="padding:12px;">
          <div class="v8-editor-wrap">
            <pre id="editorGutter" class="v8-editor-gutter" aria-hidden="true">${lineNumbers}</pre>
            <textarea id="code" class="v8-editor-textarea" spellcheck="false" oninput="syncLineNumbers()" onscroll="syncScroll()">${escapedCode}</textarea>
          </div>
        </div>
      </div>
    </div>

    <div id="tab-overview" class="worker-tab-panel" style="display:none;">
      <div class="v8-grid v8-grid-2">
        <div class="v8-card">
          <div class="v8-card-header"><h3 class="v8-card-title">Worker Details</h3></div>
          <div class="v8-card-body">
            <div class="v8-field">
              <div class="v8-label">File Path</div>
              <div class="v8-mono text-sm">./functions/${escapeHtml(name)}</div>
            </div>
            <div class="v8-field">
              <div class="v8-label">Execution Endpoint</div>
              <div class="v8-mono text-sm">${escapeHtml(endpointDisplay)}</div>
            </div>
            <div class="v8-field" style="margin-bottom:0;">
              <div class="v8-label">Injected Services</div>
              <div class="flex gap-2 flex-wrap mt-2">
                <span class="v8-badge v8-badge-info">db (LibSQL)</span>
                <span class="v8-badge v8-badge-info">cache (Valkey)</span>
                <span class="v8-badge v8-badge-info">s3 (SeaweedFS)</span>
              </div>
            </div>
          </div>
        </div>
        <div class="v8-card">
          <div class="v8-card-header"><h3 class="v8-card-title">Quick Test</h3></div>
          <div class="v8-card-body">
            <p class="text-sm text-muted mb-3">Invoke the worker directly in a new tab using its active HTTP endpoint.</p>
            <button type="button" onclick="testWorker()" class="v8-btn v8-btn-secondary">${icon("external-link", 14)}Open Worker Endpoint</button>
          </div>
        </div>
      </div>
    </div>

    <div id="tab-logs" class="worker-tab-panel" style="display:none;">
      <div class="v8-card">
        <div class="v8-card-header">
          <h3 class="v8-card-title">${icon("terminal", 15)}Execution Logs (Last 50)</h3>
          <button type="button" onclick="location.reload()" class="v8-btn v8-btn-sm">${icon("refresh", 13)}Refresh</button>
        </div>
        <div class="v8-card-body">
          <div class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:14px;border-radius:var(--radius-sm);min-height:280px;max-height:480px;overflow-y:auto;">
            ${logs.length === 0
              ? '<div style="color:#64748B;">No execution logs recorded yet.</div>'
              : logs.map((l) => `<div style="margin-bottom:4px;">${escapeHtml(l)}</div>`).join("")}
          </div>
        </div>
      </div>
    </div>

    <div id="tab-settings" class="worker-tab-panel" style="display:none;">
      <div class="v8-grid v8-grid-2 mb-5">
        <div class="v8-card">
          <div class="v8-card-header"><h3 class="v8-card-title">${icon("settings", 15)}Runtime Configuration</h3></div>
          <div class="v8-card-body">
            <div class="v8-field"><div class="v8-label">Worker File</div><div class="v8-mono text-sm">functions/${escapeHtml(name)}</div></div>
            <div class="v8-field"><div class="v8-label">HTTP Endpoint</div><div class="v8-mono text-sm">${escapeHtml(endpointDisplay)}</div></div>
            <div class="v8-field"><label class="v8-label" for="runtimeKind">Runtime</label><select class="v8-input" id="runtimeKind"><option value="legacy-deno">Legacy Deno (trusted code)</option><option value="workerd">Workerd (isolated fetch handler)</option></select></div>
            <div class="v8-field"><label class="v8-label" for="compatDate">Compatibility date</label><input type="date" id="compatDate" class="v8-input"></div>
            <div class="v8-field"><label class="v8-label" for="runtimeProject">Project ID</label><input id="runtimeProject" class="v8-input" value="default"></div>
            <div class="v8-field"><label class="v8-label" for="runtimeBindings">Bindings (JSON: ENV, SECRETS, DB, KV_NAMESPACE, R2_BUCKET, QUEUE, DURABLE_OBJECT with className, AI, CACHE, SERVICE, ASSETS, ANALYTICS, VECTORIZE)</label><textarea id="runtimeBindings" class="v8-input" rows="4">[]</textarea></div>
            <div class="v8-field"><label class="v8-label" for="runtimeCron">Cron mode</label><select id="runtimeCron" class="v8-input"><option value="http">Legacy HTTP</option><option value="scheduled">Scheduled handler</option></select></div>
            <div class="v8-field"><label class="v8-label" for="runtimePreview">Development preview bindings (ENV/SECRETS JSON)</label><textarea id="runtimePreview" class="v8-input" rows="3">[]</textarea></div>
            <div class="v8-field"><label class="v8-label" for="runtimeQueues">Queue consumers (JSON array; requires opt-in scheduler)</label><input id="runtimeQueues" class="v8-input" value="[]"></div>
            <label><input type="checkbox" id="runtimeSocket"> Allow bounded WebSocket connections (60 s max)</label><br>
            <label><input type="checkbox" id="runtimeEgress"> Allow public network requests</label>
            <button type="button" class="v8-btn v8-btn-primary mt-3" onclick="saveRuntime()">Save Runtime</button>
            <p id="runtimeResult" class="text-xs text-muted"></p>
          </div>
        </div>
        <div class="v8-card">
          <div class="v8-card-header"><h3 class="v8-card-title">${icon("layers", 15)}Connected Platform Services</h3></div>
          <div class="v8-card-body flex flex-wrap gap-2">
            <a href="/admin/deployments" class="v8-btn v8-btn-sm">${icon("upload", 13)}Deployment History</a>
            <a href="/admin/secrets" class="v8-btn v8-btn-sm">${icon("shield", 13)}Manage Secrets</a>
            <a href="/admin/cron" class="v8-btn v8-btn-sm">${icon("clock", 13)}Cron Triggers</a>
            <a href="/admin/routes" class="v8-btn v8-btn-sm">${icon("globe", 13)}Custom Routes</a>
            <a href="/admin/observability" class="v8-btn v8-btn-sm">${icon("activity", 13)}Logs & Metrics</a>
          </div>
        </div>
      </div>
      <div class="v8-card">
        <div class="v8-card-header"><h3 class="v8-card-title">Danger Zone</h3></div>
        <div class="v8-card-body flex items-center justify-between flex-wrap gap-3">
          <div>
            <strong>Delete this Worker</strong>
            <p class="text-sm text-muted" style="margin:2px 0 0;">Permanently removes <span class="v8-mono">functions/${escapeHtml(name)}</span> from disk.</p>
          </div>
          <button type="button" onclick="deleteCurrentWorker()" class="v8-btn v8-btn-danger-solid">${icon("trash", 14)}Delete Worker</button>
        </div>
      </div>
    </div>
  `;

  const scripts = `<script>
    function switchWorkerTab(tabId) {
      document.querySelectorAll('.worker-tab-panel').forEach(function(p) { p.style.display = 'none'; });
      document.querySelectorAll('.v8-tab[data-tab]').forEach(function(t) { t.classList.remove('active'); });
      var panel = document.getElementById('tab-' + tabId);
      var btn = document.querySelector('.v8-tab[data-tab="' + tabId + '"]');
      if (panel) panel.style.display = '';
      if (btn) btn.classList.add('active');
      if (tabId === "settings") loadRuntime();
    }

    async function loadRuntime() {
      const d=await fetch('/admin/api/workers/${name}/runtime').then(r=>r.json());
      if(!d.success)return;
      const v=d.data;
      document.getElementById('runtimeKind').value=v.runtime||'legacy-deno';
      document.getElementById('compatDate').value=v.compatibilityDate;
      document.getElementById('runtimeProject').value=v.projectId||'default';
      document.getElementById('runtimeBindings').value=JSON.stringify(v.bindings||[],null,2);
      document.getElementById('runtimeEgress').checked=v.allowEgress===true;
      document.getElementById('runtimeSocket').checked=v.allowWebSocket===true;
      document.getElementById('runtimeQueues').value=JSON.stringify(v.queueConsumers||[]);
      document.getElementById('runtimeCron').value=v.cronMode||'http';
      document.getElementById('runtimePreview').value=JSON.stringify(v.previewBindings||[],null,2);
    }
    async function saveRuntime() {
      const msg=document.getElementById('runtimeResult');
      try {
        const r=await fetch('/admin/api/workers/${name}/runtime',{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({runtime:document.getElementById('runtimeKind').value,compatibilityDate:document.getElementById('compatDate').value,projectId:document.getElementById('runtimeProject').value,bindings:JSON.parse(document.getElementById('runtimeBindings').value),queueConsumers:JSON.parse(document.getElementById('runtimeQueues').value),cronMode:document.getElementById('runtimeCron').value,previewBindings:JSON.parse(document.getElementById('runtimePreview').value),allowWebSocket:document.getElementById('runtimeSocket').checked,allowEgress:document.getElementById('runtimeEgress').checked})});
        const d=await r.json();msg.textContent=d.success?'Runtime settings saved':d.error;
      }catch(e){msg.textContent=String(e);}
    }

    function syncLineNumbers() {
      var ta = document.getElementById('code');
      var gutter = document.getElementById('editorGutter');
      if (!ta || !gutter) return;
      var lines = Math.max(ta.value.split('\\n').length, 20);
      var out = [];
      for (var i = 1; i <= lines; i++) out.push(i);
      gutter.textContent = out.join('\\n');
    }

    function syncScroll() {
      var ta = document.getElementById('code');
      var gutter = document.getElementById('editorGutter');
      if (ta && gutter) gutter.scrollTop = ta.scrollTop;
    }

    function copyCode() {
      var code = document.getElementById('code').value;
      if (navigator.clipboard) {
        navigator.clipboard.writeText(code).then(function() { showToast('Code copied to clipboard', 'success'); });
      }
    }

    function getTargetWorkerName() {
      const raw = (document.getElementById('workerNameInput')?.value || '${name}').trim();
      return raw.toLowerCase().endsWith('.ts') ? raw.slice(0, -3) : raw;
    }

    function updateWorkerNamePreview() {
      const funcName = getTargetWorkerName() || 'new';
      const ep = document.getElementById('workerEndpointDisplay');
      if (ep) {
        const idx = ep.textContent.indexOf('/run/');
        if (idx !== -1) {
          ep.textContent = ep.textContent.slice(0, idx) + '/run/' + funcName;
        }
      }
    }

    async function saveCode() {
      const code = document.getElementById('code').value;
      const msg = document.getElementById('message');
      const baseName = getTargetWorkerName();
      if (!/^[a-zA-Z0-9_-]+$/.test(baseName)) {
        msg.innerHTML = '<div class="v8-alert v8-alert-error">Invalid worker name. Use letters, numbers, hyphens, or underscores.</div>';
        return;
      }
      const targetName = baseName + '.ts';
      try {
        const res = await fetch('/admin/worker/' + encodeURIComponent(targetName), {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: 'code=' + encodeURIComponent(code)
        });
        const data = await res.json();
        if (data.success) {
          msg.innerHTML = '<div class="v8-alert v8-alert-success">Saved successfully as ' + targetName + '!</div>';
          showToast('Worker saved', 'success');
          if (targetName !== '${name}') {
            window.location.href = '/admin/worker/' + encodeURIComponent(targetName);
            return;
          }
          setTimeout(() => msg.innerHTML = '', 3000);
        } else {
          msg.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + data.error + '</div>';
        }
      } catch (err) {
        msg.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + err.message + '</div>';
      }
    }

    async function testWorker() {
      switchWorkerTab('test');
      const funcName = getTargetWorkerName() || '${name}'.replace('.ts', '');
      const method = (document.getElementById('testMethod')?.value || 'GET').toUpperCase();
      const qs = (document.getElementById('testQuery')?.value || '').trim();
      const rawBody = (document.getElementById('testBody')?.value || '').trim();
      const rawHeaders = (document.getElementById('testHeaders')?.value || '').trim();
      const out = document.getElementById('testOutput');
      const meta = document.getElementById('testMeta');

      let headers = {};
      if (rawHeaders) {
        try { headers = JSON.parse(rawHeaders); } catch { out.textContent = 'Invalid JSON in Custom Headers'; return; }
      }
      const opts = { method, headers };
      if (method !== 'GET' && method !== 'HEAD' && rawBody) {
        headers['Content-Type'] = headers['Content-Type'] || 'application/json';
        opts.body = rawBody;
      }

      const baseUrl = ${isLocalhostMode ? "window.location.origin + '/run/' + funcName" : "'http://api." + domain + ":" + port + "/run/' + funcName"};
      const workerUrl = qs ? (baseUrl + '?' + qs.replace(/^\\?/, '')) : baseUrl;

      out.textContent = 'Running ' + method + ' ' + workerUrl + '...';
      const t0 = performance.now();
      try {
        const res = await fetch(workerUrl, opts);
        const elapsed = Math.round(performance.now() - t0);
        const text = await res.text();
        const bytes = new Blob([text]).size;
        meta.innerHTML =
          '<span class="v8-badge ' + (res.ok ? 'v8-badge-success' : 'v8-badge-error') + '">HTTP ' + res.status + '</span>' +
          '<span class="v8-badge v8-badge-info">' + elapsed + ' ms</span>' +
          '<span class="v8-badge v8-badge-neutral">' + bytes + ' B</span>';
        try {
          out.textContent = JSON.stringify(JSON.parse(text), null, 2);
        } catch {
          out.textContent = text;
        }
      } catch (err) {
        meta.innerHTML = '<span class="v8-badge v8-badge-error">Network Error</span>';
        out.textContent = String(err);
      }
    }

    async function deleteCurrentWorker() {
      if (!confirm('Delete worker: ${name}?')) return;
      try {
        const res = await fetch('/admin/worker/${name}', { method: 'DELETE' });
        const data = await res.json();
        if (data.success) {
          location.href = '/admin/workers';
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }

    document.addEventListener('keydown', function(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        saveCode();
      }
    });
  </script>`;

  return renderAppShell({
    title: `Worker: ${name}`,
    activeNav: "workers",
    breadcrumbs: [
      { label: "V8Box", href: "/admin" },
      { label: "Workers", href: "/admin/workers" },
      { label: name },
    ],
    content,
    scripts,
    hostname,
  });
}

// ============================================================================
// 5. PAGES MANAGER
// ============================================================================

export function renderPagesManagerPage(
  projects: Array<PageProject & { hits?: number; wave?: number[] }>,
  getProjectBaseUrl: (projectName: string) => string,
  hostname?: string,
): string {
  const rows = projects.length === 0
    ? `<tr><td colspan="5"><div class="v8-empty">${icon("globe", 26)}<div class="v8-empty-title">No Pages projects yet</div><p class="text-sm">Upload a ZIP archive of your static site (dist/) to deploy.</p></div></td></tr>`
    : projects.map((p) => {
        const url = getProjectBaseUrl(p.name);
        return `<tr>
          <td class="v8-mono"><strong>${escapeHtml(p.name)}</strong></td>
          <td><span class="v8-badge v8-badge-neutral">${p.files} items</span></td>
          <td>${renderMiniWaveSvg(p.wave, p.hits ?? 0)}</td>
          <td><a href="${escapeHtml(url)}" target="_blank" class="v8-mono text-sm" style="color:var(--secondary-blue);">${escapeHtml(url)} ${icon("external-link", 12)}</a></td>
          <td class="text-right">
            <div class="flex items-center gap-2" style="justify-content:flex-end;">
              <a href="${escapeHtml(url)}" target="_blank" class="v8-btn v8-btn-sm">${icon("external-link", 13)}Visit</a>
              <button type="button" onclick="deleteProject('${escapeHtml(p.name)}')" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete</button>
            </div>
          </td>
        </tr>`;
      }).join("");

  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">Pages</h1>
        <p class="v8-page-desc">Static website hosting with automatic ZIP extraction and subdomain/path routing.</p>
      </div>
    </div>

    <div class="v8-tabs">
      <span class="v8-tab active">${icon("globe", 14)}Projects & Deployments</span>
      <a href="/admin/routes" class="v8-tab">${icon("globe", 14)}Custom Domains</a>
      <a href="/admin/deployments" class="v8-tab">${icon("upload", 14)}Version History</a>
    </div>

    <section class="v8-card mb-5">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("upload", 16)}Deploy Static Site (ZIP Upload)</h2>
      </div>
      <div class="v8-card-body">
        <form onsubmit="uploadProject(event)" class="v8-grid v8-grid-3" style="align-items:end;">
          <div class="v8-field" style="margin-bottom:0;">
            <label for="projectName" class="v8-label">Project Name (subdomain / path)</label>
            <input type="text" id="projectName" class="v8-input" placeholder="mysite" pattern="[a-zA-Z0-9_-]+">
          </div>
          <div class="v8-field" style="margin-bottom:0;">
            <label for="zipFile" class="v8-label">ZIP Archive (.zip)</label>
            <input type="file" id="zipFile" class="v8-input" accept=".zip" required>
          </div>
          <div>
            <button type="submit" class="v8-btn v8-btn-primary" style="width:100%;">${icon("upload", 15)}Upload & Extract</button>
          </div>
        </form>
        <div id="uploadMessage" class="mt-3"></div>
      </div>
    </section>

    <section class="v8-card">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("folder", 16)}Deployed Projects (${projects.length})</h2>
      </div>
      <div class="v8-table-wrap">
        <table class="v8-table">
          <thead>
            <tr>
              <th>Project Name</th>
              <th>Files</th>
              <th>Traffic</th>
              <th>Website URL</th>
              <th class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </section>
  `;

  const scripts = `<script>
    async function uploadProject(e) {
      e.preventDefault();
      const msg = document.getElementById('uploadMessage');
      const projectName = document.getElementById('projectName').value;
      const zipFile = document.getElementById('zipFile').files[0];

      if (!zipFile) {
        msg.innerHTML = '<div class="v8-alert v8-alert-error">Please select a ZIP file</div>';
        return;
      }

      const formData = new FormData();
      formData.append('file', zipFile);
      if (projectName) formData.append('project_name', projectName);

      msg.innerHTML = '<div class="v8-alert v8-alert-info">Uploading and extracting...</div>';

      try {
        const res = await fetch('/admin/pages/upload', {
          method: 'POST',
          body: formData
        });
        const data = await res.json();
        if (data.success) {
          msg.innerHTML = '<div class="v8-alert v8-alert-success">Project uploaded successfully!</div>';
          showToast('Project deployed', 'success');
          setTimeout(() => location.reload(), 1200);
        } else {
          msg.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + data.error + '</div>';
        }
      } catch (err) {
        msg.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + err.message + '</div>';
      }
    }

    async function deleteProject(name) {
      if (!confirm('Delete project: ' + name + '? This will remove all files.')) return;
      try {
        const res = await fetch('/admin/pages/' + name, { method: 'DELETE' });
        const data = await res.json();
        if (data.success) {
          showToast('Project deleted: ' + name, 'success');
          location.reload();
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }
  </script>`;

  return renderAppShell({
    title: "Pages",
    activeNav: "pages",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Compute" }, { label: "Pages" }],
    content,
    scripts,
    hostname,
  });
}

// ============================================================================
// 6. SQL DATABASE EXPLORER
// ============================================================================

export function renderDatabaseExplorerPage(hostname?: string): string {
  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">SQL Database Explorer</h1>
        <p class="v8-page-desc">Manage LibSQL database namespaces, tables, rows, and raw SQL queries.</p>
      </div>
      <div class="flex items-center gap-2">
        <button type="button" onclick="loadDatabases()" class="v8-btn">${icon("refresh", 14)}Refresh</button>
      </div>
    </div>

    <div id="dbMessage" class="mb-4"></div>
    <section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">Worker D1 database (isolated SQLite)</h2></div><div class="v8-card-body">
      <p class="text-sm text-muted">Use the exact DB binding target. This database is separate from the legacy LibSQL explorer below.</p>
      <div class="v8-grid v8-grid-2"><input id="d1Name" class="v8-input" placeholder="Database binding target"><input id="d1Project" class="v8-input" value="default" placeholder="Project ID"></div>
      <textarea id="d1Query" class="v8-input mt-3" rows="3" placeholder="SELECT name FROM sqlite_master"></textarea>
      <input id="d1Params" class="v8-input mt-3" value="[]" placeholder="Parameter array (JSON)">
      <button type="button" class="v8-btn v8-btn-primary mt-3" onclick="runD1()">Execute statement</button>
      <pre id="d1Result" class="v8-mono text-xs" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre>
    </div></section>

    <div class="v8-grid v8-grid-2 mb-5">
      <section class="v8-card">
        <div class="v8-card-header">
          <h2 class="v8-card-title">${icon("database", 15)}Database Namespace</h2>
        </div>
        <div class="v8-card-body">
          <div class="v8-field">
            <label for="databaseSelect" class="v8-label">Active Database</label>
            <div class="flex gap-2">
              <select id="databaseSelect" class="v8-select"></select>
              <button type="button" onclick="loadDatabases()" class="v8-btn" title="Reload databases">${icon("refresh", 14)}</button>
            </div>
          </div>
          <div class="v8-field">
            <label for="newDatabaseName" class="v8-label">Create New Database</label>
            <div class="flex gap-2">
              <input id="newDatabaseName" type="text" class="v8-input" placeholder="crm">
              <button type="button" onclick="createDatabase()" class="v8-btn v8-btn-primary">${icon("plus", 14)}Create</button>
            </div>
          </div>
          <button type="button" onclick="deleteDatabase()" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete Active Database</button>
        </div>
      </section>

      <section class="v8-card">
        <div class="v8-card-header">
          <h2 class="v8-card-title">${icon("table", 15)}Tables & Schema</h2>
        </div>
        <div class="v8-card-body">
          <div class="v8-field">
            <label for="tableSelect" class="v8-label">Active Table</label>
            <div class="flex gap-2">
              <select id="tableSelect" class="v8-select"></select>
              <button type="button" onclick="loadTables()" class="v8-btn" title="Reload tables">${icon("refresh", 14)}</button>
            </div>
          </div>
          <div class="flex flex-wrap gap-2 mb-3">
            <button type="button" onclick="readRows()" class="v8-btn v8-btn-secondary v8-btn-sm">${icon("table", 13)}Read Rows</button>
            <button type="button" onclick="deleteTable()" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete Active Table</button>
          </div>
          <details>
            <summary class="v8-label" style="cursor:pointer;">+ Create New Table</summary>
            <div class="mt-3">
              <div class="v8-field">
                <label for="newTableName" class="v8-label">Table Name</label>
                <input id="newTableName" type="text" class="v8-input" placeholder="customers">
              </div>
              <div class="v8-field">
                <label for="tableColumns" class="v8-label">Columns (JSON Array)</label>
                <textarea id="tableColumns" rows="5" class="v8-textarea v8-textarea-code">[
  {"name":"id","type":"INTEGER","primaryKey":true,"autoIncrement":true},
  {"name":"name","type":"TEXT","nullable":false},
  {"name":"email","type":"TEXT","unique":true},
  {"name":"status","type":"TEXT","default":"active"}
]</textarea>
              </div>
              <button type="button" onclick="createTable()" class="v8-btn v8-btn-primary v8-btn-sm">${icon("plus", 13)}Create Table</button>
            </div>
          </details>
        </div>
      </section>
    </div>

    <section class="v8-card mb-5">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("terminal", 15)}SQL Query Editor</h2>
      </div>
      <div class="v8-card-body">
        <div class="v8-field">
          <label for="databaseName" class="v8-label">Target Database</label>
          <input id="databaseName" type="text" class="v8-input v8-mono" placeholder="global">
        </div>
        <div class="v8-field">
          <label for="sqlQuery" class="v8-label">SQL Statement</label>
          <textarea id="sqlQuery" rows="5" class="v8-textarea v8-textarea-code" placeholder="SELECT * FROM customers LIMIT 20;"></textarea>
        </div>
        <button type="button" onclick="executeQuery()" class="v8-btn v8-btn-primary">${icon("play", 14)}Execute Query</button>
      </div>
    </section>

    <section class="v8-card mb-5">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("edit", 15)}Row Operations (Insert / Search / Update / Delete)</h2>
      </div>
      <div class="v8-card-body v8-grid v8-grid-2">
        <div>
          <label for="insertRowData" class="v8-label">Insert Row (JSON Object)</label>
          <textarea id="insertRowData" rows="6" class="v8-textarea v8-textarea-code">{
  "name": "Andi",
  "email": "andi@example.com",
  "status": "active"
}</textarea>
          <div class="flex gap-2 mt-3">
            <button type="button" onclick="insertRow()" class="v8-btn v8-btn-primary v8-btn-sm">${icon("plus", 13)}Insert Row</button>
            <button type="button" onclick="readRows()" class="v8-btn v8-btn-sm">${icon("refresh", 13)}Read Rows</button>
          </div>
        </div>

        <div>
          <div class="v8-field">
            <label for="whereClause" class="v8-label">Where Filter</label>
            <input id="whereClause" type="text" class="v8-input v8-mono" value="email = ?">
          </div>
          <div class="v8-field">
            <label for="whereArgs" class="v8-label">Where Args (JSON Array)</label>
            <textarea id="whereArgs" rows="2" class="v8-textarea v8-textarea-code">["andi@example.com"]</textarea>
          </div>
          <div class="v8-field">
            <label for="updateWhereData" class="v8-label">Update Data (JSON Object)</label>
            <textarea id="updateWhereData" rows="2" class="v8-textarea v8-textarea-code">{
  "status": "inactive"
}</textarea>
          </div>
          <div class="flex gap-2 flex-wrap">
            <button type="button" onclick="searchRows()" class="v8-btn v8-btn-secondary v8-btn-sm">${icon("search", 13)}Search</button>
            <button type="button" onclick="updateRowsByWhere()" class="v8-btn v8-btn-sm">${icon("edit", 13)}Update</button>
            <button type="button" onclick="deleteRowsByWhere()" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete</button>
          </div>
        </div>
      </div>
    </section>

    <section id="results" class="v8-card">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("table", 15)}Query & Table Results</h2>
      </div>
      <div class="v8-card-body">
        <div id="resultsContent" class="text-muted text-sm">Select a table or execute a SQL query to view results.</div>
      </div>
    </section>
  `;

  const scripts = `<script>
    async function runD1(){
      const out=document.getElementById('d1Result'),name=document.getElementById('d1Name').value.trim(),sql=document.getElementById('d1Query').value;
      if(!name||!sql.trim()){out.textContent='Database name and SQL are required';return;}
      try{const r=await fetch('/admin/api/d1/'+encodeURIComponent(name)+'/query',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({projectId:document.getElementById('d1Project').value,statements:[{sql,params:JSON.parse(document.getElementById('d1Params').value)}]})});out.textContent=JSON.stringify(await r.json(),null,2);}catch(e){out.textContent=e.message;}
    }

    function getActiveDatabase() {
      const selected = document.getElementById('databaseSelect');
      if (!selected || !selected.value) return 'global';
      return selected.value;
    }

    function getActiveTable() {
      const selected = document.getElementById('tableSelect');
      return selected && selected.value ? selected.value : '';
    }

    function showMessage(type, message) {
      const el = document.getElementById('dbMessage');
      const cls = type === 'success' ? 'v8-alert-success' : type === 'error' ? 'v8-alert-error' : 'v8-alert-info';
      el.innerHTML = '<div class="v8-alert ' + cls + '">' + escapeHtml(message) + '</div>';
      showToast(message, type);
      setTimeout(() => {
        if (el.textContent && el.textContent.includes(message)) {
          el.innerHTML = '';
        }
      }, 3500);
    }

    function escapeHtml(value) {
      return String(value)
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#39;');
    }

    async function loadDatabases() {
      try {
        const res = await fetch('/admin/database/databases');
        const data = await res.json();
        if (!data.success) {
          showMessage('error', data.error || 'Failed to load databases');
          return;
        }
        const select = document.getElementById('databaseSelect');
        const current = select.value || 'global';
        const databases = data.data.databases || [];
        select.innerHTML = databases.map((name) => '<option value="' + escapeHtml(name) + '">' + escapeHtml(name) + '</option>').join('');
        select.value = databases.includes(current) ? current : (databases[0] || 'global');
        document.getElementById('databaseName').value = select.value || 'global';
        await loadTables();
      } catch (err) {
        showMessage('error', 'Failed to load databases: ' + err.message);
      }
    }

    async function createDatabase() {
      const name = document.getElementById('newDatabaseName').value.trim();
      if (!name) { showMessage('error', 'Database name is required'); return; }
      try {
        const res = await fetch('/admin/database/databases', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name }),
        });
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Failed to create database'); return; }
        showMessage('success', 'Database created: ' + name);
        document.getElementById('newDatabaseName').value = '';
        await loadDatabases();
        document.getElementById('databaseSelect').value = name;
        document.getElementById('databaseName').value = name;
        await loadTables();
      } catch (err) {
        showMessage('error', 'Failed to create database: ' + err.message);
      }
    }

    async function deleteDatabase() {
      const database = getActiveDatabase();
      if (database === 'global') { showMessage('error', 'Database global cannot be deleted'); return; }
      if (!confirm('Delete database ' + database + ' and all its tables?')) return;
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database), { method: 'DELETE' });
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Failed to delete database'); return; }
        showMessage('success', 'Database deleted: ' + database);
        await loadDatabases();
      } catch (err) {
        showMessage('error', 'Failed to delete database: ' + err.message);
      }
    }

    async function loadTables() {
      const database = getActiveDatabase();
      document.getElementById('databaseName').value = database;
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables');
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Failed to load tables'); return; }
        const tables = data.data.tables || [];
        const select = document.getElementById('tableSelect');
        const current = select.value || '';
        select.innerHTML = tables.map((name) => '<option value="' + escapeHtml(name) + '">' + escapeHtml(name) + '</option>').join('');
        if (tables.length > 0) {
          select.value = tables.includes(current) ? current : tables[0];
        }
      } catch (err) {
        showMessage('error', 'Failed to load tables: ' + err.message);
      }
    }

    async function createTable() {
      const database = getActiveDatabase();
      const tableName = document.getElementById('newTableName').value.trim();
      const columnsRaw = document.getElementById('tableColumns').value;
      if (!tableName) { showMessage('error', 'Table name is required'); return; }
      let columns;
      try { columns = JSON.parse(columnsRaw); } catch { showMessage('error', 'Columns JSON is invalid'); return; }
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ tableName, columns }),
        });
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Failed to create table'); return; }
        showMessage('success', 'Table created: ' + tableName);
        document.getElementById('newTableName').value = '';
        await loadTables();
        document.getElementById('tableSelect').value = tableName;
      } catch (err) {
        showMessage('error', 'Failed to create table: ' + err.message);
      }
    }

    async function deleteTable() {
      const database = getActiveDatabase();
      const table = getActiveTable();
      if (!table) { showMessage('error', 'Please select a table first'); return; }
      if (!confirm('Delete table ' + table + ' in database ' + database + '?')) return;
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table), { method: 'DELETE' });
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Failed to delete table'); return; }
        showMessage('success', 'Table deleted: ' + table);
        await loadTables();
        document.getElementById('resultsContent').innerHTML = '<div class="text-muted">Table deleted.</div>';
      } catch (err) {
        showMessage('error', 'Failed to delete table: ' + err.message);
      }
    }

    async function insertRow() {
      const database = getActiveDatabase();
      const table = getActiveTable();
      if (!table) { showMessage('error', 'Please select a table first'); return; }
      let rowData;
      try { rowData = JSON.parse(document.getElementById('insertRowData').value); } catch { showMessage('error', 'Invalid JSON for row data'); return; }
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ data: rowData }),
        });
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Failed to insert row'); return; }
        showMessage('success', 'Row inserted. Affected: ' + (data.data.rowsAffected || 0));
        await readRows();
      } catch (err) {
        showMessage('error', 'Failed to insert row: ' + err.message);
      }
    }

    async function readRows() {
      const database = getActiveDatabase();
      const table = getActiveTable();
      if (!table) { showMessage('error', 'Please select a table first'); return; }
      const resultsContent = document.getElementById('resultsContent');
      resultsContent.innerHTML = '<div class="v8-alert v8-alert-info">Loading rows...</div>';
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows?limit=50&order=DESC');
        const data = await res.json();
        if (!data.success) { resultsContent.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + escapeHtml(data.error || 'Failed') + '</div>'; return; }
        renderRowsResult(data.data);
      } catch (err) {
        resultsContent.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + escapeHtml(err.message) + '</div>';
      }
    }

    function parseWherePayload() {
      const where = document.getElementById('whereClause').value.trim();
      const whereArgsRaw = document.getElementById('whereArgs').value.trim() || '[]';
      if (!where) throw new Error('Where clause is required');
      let whereArgs;
      try { whereArgs = JSON.parse(whereArgsRaw); } catch { throw new Error('Invalid JSON for whereArgs'); }
      if (!Array.isArray(whereArgs)) throw new Error('whereArgs must be a JSON array');
      return { where, whereArgs };
    }

    async function searchRows() {
      const database = getActiveDatabase();
      const table = getActiveTable();
      if (!table) { showMessage('error', 'Please select a table first'); return; }
      let wherePayload;
      try { wherePayload = parseWherePayload(); } catch (err) { showMessage('error', err.message); return; }
      const resultsContent = document.getElementById('resultsContent');
      resultsContent.innerHTML = '<div class="v8-alert v8-alert-info">Searching rows...</div>';
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows/search', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ...wherePayload, limit: 50, offset: 0, order: 'DESC' }),
        });
        const data = await res.json();
        if (!data.success) { resultsContent.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + escapeHtml(data.error || 'Search failed') + '</div>'; return; }
        renderRowsResult(data.data);
      } catch (err) {
        resultsContent.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + escapeHtml(err.message) + '</div>';
      }
    }

    async function updateRowsByWhere() {
      const database = getActiveDatabase();
      const table = getActiveTable();
      if (!table) { showMessage('error', 'Please select a table first'); return; }
      let wherePayload, updateData;
      try {
        wherePayload = parseWherePayload();
        updateData = JSON.parse(document.getElementById('updateWhereData').value);
      } catch (err) { showMessage('error', err.message || 'Invalid payload'); return; }
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ data: updateData, ...wherePayload }),
        });
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Update failed'); return; }
        showMessage('success', 'Rows updated: ' + (data.data.rowsAffected || 0));
        await searchRows();
      } catch (err) {
        showMessage('error', 'Update failed: ' + err.message);
      }
    }

    async function deleteRowsByWhere() {
      const database = getActiveDatabase();
      const table = getActiveTable();
      if (!table) { showMessage('error', 'Please select a table first'); return; }
      let wherePayload;
      try { wherePayload = parseWherePayload(); } catch (err) { showMessage('error', err.message); return; }
      if (!confirm('Delete matching rows from table ' + table + '?')) return;
      try {
        const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows', {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(wherePayload),
        });
        const data = await res.json();
        if (!data.success) { showMessage('error', data.error || 'Delete failed'); return; }
        showMessage('success', 'Rows deleted: ' + (data.data.rowsAffected || 0));
        await readRows();
      } catch (err) {
        showMessage('error', 'Delete failed: ' + err.message);
      }
    }

    function renderRowsResult(result) {
      const resultsContent = document.getElementById('resultsContent');
      if (!result.rows || result.rows.length === 0) {
        resultsContent.innerHTML = '<div class="text-muted text-sm">No rows found.</div>';
        return;
      }
      let html = '<div class="v8-table-wrap"><table class="v8-table"><thead><tr>';
      (result.columns || []).forEach((col) => { html += '<th>' + escapeHtml(col) + '</th>'; });
      html += '</tr></thead><tbody>';
      result.rows.forEach((row) => {
        html += '<tr>';
        Object.values(row).forEach((val) => {
          html += '<td class="v8-mono text-sm">' + (val !== null ? escapeHtml(val) : '<span class="text-muted">NULL</span>') + '</td>';
        });
        html += '</tr>';
      });
      html += '</tbody></table></div><div class="mt-3 text-xs text-muted">Rows returned: ' + result.rows.length + '</div>';
      resultsContent.innerHTML = html;
    }

    async function executeQuery() {
      const query = document.getElementById('sqlQuery').value;
      const database = (document.getElementById('databaseName').value || 'global').trim() || 'global';
      const resultsContent = document.getElementById('resultsContent');
      if (!query.trim()) { resultsContent.innerHTML = '<div class="v8-alert v8-alert-error">Please enter a SQL query</div>'; return; }
      resultsContent.innerHTML = '<div class="v8-alert v8-alert-info">Executing query...</div>';
      try {
        const res = await fetch('/admin/database/query', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: 'query=' + encodeURIComponent(query) + '&database=' + encodeURIComponent(database)
        });
        const data = await res.json();
        if (data.success) {
          const result = data.data || {};
          if (result.rows && result.rows.length > 0) {
            renderRowsResult(result);
          } else {
            resultsContent.innerHTML = '<div class="v8-alert v8-alert-success">Query executed successfully. Rows affected: ' + (result.rowsAffected || 0) + '</div>';
          }
        } else {
          resultsContent.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + escapeHtml(data.error) + '</div>';
        }
      } catch (err) {
        resultsContent.innerHTML = '<div class="v8-alert v8-alert-error">Error: ' + escapeHtml(err.message) + '</div>';
      }
    }

    document.getElementById('databaseSelect').addEventListener('change', async () => {
      document.getElementById('databaseName').value = getActiveDatabase();
      await loadTables();
    });

    document.getElementById('tableSelect').addEventListener('change', async () => {
      if (getActiveTable()) await readRows();
    });

    loadDatabases();
  </script>`;

  return renderAppShell({
    title: "SQL Database",
    activeNav: "database",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Storage & Databases" }, { label: "SQL Database" }],
    content,
    scripts,
    hostname,
  });
}

// ============================================================================
// 7. OBJECT STORAGE (S3 BROWSER)
// ============================================================================

export function renderS3BrowserPage(
  buckets: S3Bucket[],
  selectedBucket: string,
  objects: S3Object[],
  error?: string,
  hostname?: string,
): string {
  const bucketOptions = buckets.map((b) => {
    const safe = escapeHtml(b.name);
    const sel = b.name === selectedBucket ? "selected" : "";
    return `<option value="${safe}" ${sel}>${safe}</option>`;
  }).join("");

  const objectRows = objects.length === 0
    ? `<tr><td colspan="4"><div class="v8-empty">${icon("hard-drive", 26)}<div class="v8-empty-title">Bucket is empty</div><p class="text-sm">Upload files to <span class="v8-mono">${escapeHtml(selectedBucket || "-")}</span> using the form above.</p></div></td></tr>`
    : objects.map((obj) => {
        const ext = obj.key.includes(".") ? obj.key.split(".").pop()?.toUpperCase() || "FILE" : "FILE";
        return `<tr>
          <td class="v8-mono text-sm">
            ${icon(obj.key.endsWith("/") ? "folder" : "file", 14)}
            <span>${escapeHtml(obj.key)}</span>
          </td>
          <td><span class="v8-badge v8-badge-neutral">${escapeHtml(ext)}</span> · ${(obj.size / 1024).toFixed(2)} KB</td>
          <td class="text-sm text-muted">${obj.lastModified ? new Date(obj.lastModified).toLocaleString() : "-"}</td>
          <td class="text-right">
            <button type="button" onclick='deleteObject(${JSON.stringify(obj.key)})' class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete</button>
          </td>
        </tr>`;
      }).join("");

  const content = `
    <div class="v8-page-header">
      <div>
        <h1 class="v8-page-title">Object Storage</h1>
        <p class="v8-page-desc">S3-compatible object storage backed by SeaweedFS.</p>
      </div>
      <div class="flex items-center gap-2 flex-wrap">
        <span class="v8-badge v8-badge-neutral">Versioning: Planned</span>
        <span class="v8-badge v8-badge-neutral">Lifecycle: Planned</span>
      </div>
    </div>

    ${error ? `<div class="v8-alert v8-alert-error mb-4">${icon("alert-circle", 16)}<span>Error: ${escapeHtml(error)}</span></div>` : ""}

    <div class="v8-grid v8-grid-2 mb-5">
      <section class="v8-card">
        <div class="v8-card-header"><h2 class="v8-card-title">${icon("hard-drive", 15)}Active Bucket</h2></div>
        <div class="v8-card-body">
          <div class="v8-field">
            <label for="bucketSelect" class="v8-label">Select Bucket</label>
            <select id="bucketSelect" onchange="switchBucket()" class="v8-select">
              ${bucketOptions || '<option value="">No buckets available</option>'}
            </select>
          </div>
          <div class="flex flex-wrap gap-2">
            <button type="button" onclick="renameBucket()" class="v8-btn v8-btn-sm">${icon("edit", 13)}Rename Bucket</button>
            <button type="button" onclick="deleteBucket()" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete Bucket</button>
          </div>
        </div>
      </section>

      <section class="v8-card">
        <div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Create Bucket</h2></div>
        <div class="v8-card-body">
          <div class="v8-field">
            <label for="newBucketName" class="v8-label">Bucket Name</label>
            <div class="flex gap-2">
              <input id="newBucketName" type="text" class="v8-input" placeholder="my-project-bucket">
              <button type="button" onclick="createBucket()" class="v8-btn v8-btn-primary">${icon("plus", 14)}Create</button>
            </div>
          </div>
          <p class="text-xs text-muted" style="margin:0;">Lowercase alphanumeric, hyphens, and dots (3–63 chars).</p>
        </div>
      </section>
    </div>

    <section class="v8-card mb-5">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("upload", 15)}Upload Object to <span class="v8-mono">${escapeHtml(selectedBucket || "-")}</span></h2>
      </div>
      <div class="v8-card-body">
        <div class="v8-grid v8-grid-3" style="align-items:end;">
          <div class="v8-field" style="margin-bottom:0;">
            <label for="uploadFile" class="v8-label">File</label>
            <input id="uploadFile" type="file" class="v8-input">
          </div>
          <div class="v8-field" style="margin-bottom:0;">
            <label for="uploadKey" class="v8-label">Object Key (optional)</label>
            <input id="uploadKey" type="text" class="v8-input v8-mono" placeholder="folder/filename.ext">
          </div>
          <div>
            <button type="button" onclick="uploadObject()" class="v8-btn v8-btn-primary" style="width:100%;">${icon("upload", 14)}Upload Object</button>
          </div>
        </div>
      </div>
    </section>

    <section class="v8-card">
      <div class="v8-card-header">
        <h2 class="v8-card-title">${icon("folder", 15)}Objects in <span class="v8-mono">${escapeHtml(selectedBucket || "-")}</span> (${objects.length})</h2>
      </div>
      <div class="v8-table-wrap">
        <table class="v8-table">
          <thead>
            <tr>
              <th>Object Key</th>
              <th>Type & Size</th>
              <th>Last Modified</th>
              <th class="text-right">Actions</th>
            </tr>
          </thead>
          <tbody>${objectRows}</tbody>
        </table>
      </div>
    </section>
  `;

  const scripts = `<script>
    const activeBucket = ${JSON.stringify(selectedBucket)};

    function switchBucket() {
      const selected = document.getElementById('bucketSelect').value;
      if (!selected) return;
      location.href = '/admin/s3?bucket=' + encodeURIComponent(selected);
    }

    async function createBucket() {
      const bucketName = document.getElementById('newBucketName').value.trim().toLowerCase();
      if (!bucketName) { alert('Bucket name is required'); return; }
      try {
        const res = await fetch('/admin/s3/buckets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: 'bucketName=' + encodeURIComponent(bucketName)
        });
        const data = await res.json();
        if (data.success) {
          location.href = '/admin/s3?bucket=' + encodeURIComponent(bucketName);
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }

    async function renameBucket() {
      if (!activeBucket) { alert('No active bucket selected'); return; }
      const newName = prompt('Rename bucket ' + activeBucket + ' to:', activeBucket);
      if (!newName || newName.trim().toLowerCase() === activeBucket) return;
      try {
        const res = await fetch('/admin/s3/buckets/' + encodeURIComponent(activeBucket), {
          method: 'PUT',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: 'newName=' + encodeURIComponent(newName.trim().toLowerCase())
        });
        const data = await res.json();
        if (data.success) {
          location.href = '/admin/s3?bucket=' + encodeURIComponent(newName.trim().toLowerCase());
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }

    async function deleteBucket() {
      if (!activeBucket) { alert('No active bucket selected'); return; }
      if (!confirm('Delete bucket ' + activeBucket + ' and all objects inside it?')) return;
      try {
        const res = await fetch('/admin/s3/buckets/' + encodeURIComponent(activeBucket), { method: 'DELETE' });
        const data = await res.json();
        if (data.success) {
          location.href = '/admin/s3';
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }

    async function deleteObject(key) {
      if (!activeBucket) { alert('No active bucket selected'); return; }
      if (!confirm('Delete object: ' + key + '?')) return;
      try {
        const res = await fetch('/admin/s3/object/' + encodeURIComponent(key) + '?bucket=' + encodeURIComponent(activeBucket), { method: 'DELETE' });
        const data = await res.json();
        if (data.success) {
          location.reload();
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }

    async function uploadObject() {
      if (!activeBucket) { alert('No active bucket selected'); return; }
      const fileInput = document.getElementById('uploadFile');
      const keyInput = document.getElementById('uploadKey');
      const file = fileInput.files && fileInput.files[0];
      if (!file) { alert('Please select a file first'); return; }
      const formData = new FormData();
      formData.append('bucket', activeBucket);
      formData.append('file', file);
      if (keyInput.value.trim()) formData.append('key', keyInput.value.trim());
      try {
        const res = await fetch('/admin/s3/object', { method: 'POST', body: formData });
        const data = await res.json();
        if (data.success) {
          location.reload();
        } else {
          alert('Error: ' + data.error);
        }
      } catch (err) {
        alert('Error: ' + err.message);
      }
    }
  </script>`;

  return renderAppShell({
    title: "Object Storage",
    activeNav: "s3",
    breadcrumbs: [{ label: "V8Box", href: "/admin" }, { label: "Storage & Databases" }, { label: "Object Storage" }],
    content,
    scripts,
    hostname,
  });
}
