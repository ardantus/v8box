import { icon } from "./icons.ts";
import { renderAppShell, escapeHtml } from "./layout.ts";
import type { ProjectRecord } from "../core/projects.ts";
import type { CronScheduleRecord } from "../core/cron.ts";
import type { RouteRecord } from "../core/secrets.ts";
import type { DeploymentRecord } from "../core/deployments.ts";
import type { BackupManifest } from "../core/backup.ts";
import type { AuditEvent } from "../core/security.ts";
import type { TelemetryEvent } from "../core/observability.ts";
import type { WorkflowRunRecord, ContainerWorkload, SafeAiProviderConfig, BrowserJobRecord } from "../core/advanced.ts";
import type { SafeUserRecord } from "../core/users.ts";
import type { KvItem, DoItem, QueueMsg } from "../core/storage-lite.ts";

export function renderProjectsPage(projects: ProjectRecord[], hostname?: string): string {
  const rows = projects.length === 0
    ? `<tr><td colspan="5"><div class="v8-empty">${icon("folder", 24)}<div class="v8-empty-title">No projects yet</div><p class="text-sm">Create a project to group workers, pages, databases, and secrets.</p></div></td></tr>`
    : projects.map((p) => `<tr>
        <td><strong>${escapeHtml(p.name)}</strong><div class="v8-mono text-xs text-muted">${escapeHtml(p.slug)}</div><div class="v8-mono text-xs text-muted">${escapeHtml(p.id)}</div></td>
        <td><span class="v8-badge v8-badge-success">${escapeHtml(p.status)}</span></td>
        <td class="text-sm text-muted">${p.resources.workers.length}W · ${p.resources.pages.length}P · ${p.resources.databases.length}DB</td>
        <td class="text-sm text-muted">${escapeHtml(p.updatedAt.slice(0, 16).replace("T", " "))}</td>
        <td class="text-right"><button type="button" onclick="assignResource('${escapeHtml(p.id)}')" class="v8-btn v8-btn-sm">Assign Resource</button> <button type="button" onclick="deleteProject('${escapeHtml(p.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">${icon("trash", 13)}Delete</button></td>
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
    async function assignResource(id) {
      const kind=prompt("Resource kind: workers, pages, databases, buckets, kvNamespaces, queues, durableObjects, domains");
      if(!kind)return;const name=prompt("Resource name (exact)");
      if(!name)return;
      const r=await fetch('/admin/api/projects/'+id+'/resources',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({kind,name})});const d=await r.json();if(d.success)location.reload();else alert(d.error);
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
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Add Cron Trigger</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-3" style="align-items:end;"><input id="crW" class="v8-input v8-mono" placeholder="hello.ts"><input id="crE" class="v8-input v8-mono" placeholder="*/5 * * * *"><button type="button" onclick="addCr()" class="v8-btn v8-btn-primary">Create Schedule</button></div></div></section>`;
  const scripts = `<script>
    async function addCr(){const workerName=document.getElementById('crW').value.trim(),expression=document.getElementById('crE').value.trim();if(!workerName||!expression)return alert('Worker & cron expression required');const r=await fetch('/admin/api/cron',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({workerName,expression})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function editCr(id,cur){const expression=prompt('Edit cron expression (UTC):',cur);if(!expression)return;const r=await fetch('/admin/api/cron/'+id,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({expression})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delCr(id){if(!confirm('Delete schedule?'))return;const r=await fetch('/admin/api/cron/'+id,{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Cron Triggers",
    desc: "Persistent UTC schedules for automated Worker execution.",
    activeNav: "cron",
    section: "Compute",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Worker", "Schedule (UTC)", "Status", "Last Run", "Actions"],
    rowsHtml: schedules.map((s) => `<tr><td class="v8-mono">${escapeHtml(s.workerName)}</td><td class="v8-mono">${escapeHtml(s.expression)}</td><td><span class="v8-badge ${s.enabled ? "v8-badge-success" : "v8-badge-neutral"}">${s.enabled ? "Enabled" : "Disabled"}</span></td><td class="text-sm text-muted">${escapeHtml(s.lastRunAt || "Never")}</td><td class="flex gap-2"><button type="button" onclick="editCr('${escapeHtml(s.id)}','${escapeHtml(s.expression)}')" class="v8-btn v8-btn-sm">Edit</button><button type="button" onclick="delCr('${escapeHtml(s.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No cron triggers configured yet",
    hostname,
  });
}

export function renderKvPage(items: KvItem[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Put / Update KV Entry</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-4" style="align-items:end;"><input id="kvNs" class="v8-input v8-mono" placeholder="namespace (sessions)"><input id="kvK" class="v8-input v8-mono" placeholder="key (user:1)"><input id="kvV" class="v8-input" placeholder="value"><button type="button" onclick="putKv()" class="v8-btn v8-btn-primary">Save KV</button></div></div></section>`;
  const scripts = `<script>
    async function putKv(){const namespace=document.getElementById('kvNs').value.trim(),key=document.getElementById('kvK').value.trim(),value=document.getElementById('kvV').value;if(!namespace||!key)return alert('Namespace & key required');const r=await fetch('/admin/api/kv',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({namespace,key,value})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function editKv(ns,k,cur){const value=prompt('Edit value for '+ns+'/'+k+':',cur);if(value===null)return;const r=await fetch('/admin/api/kv',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({namespace:ns,key:k,value})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delKv(ns,k){if(!confirm('Delete KV '+ns+'/'+k+'?'))return;const r=await fetch('/admin/api/kv/'+encodeURIComponent(ns)+'/'+encodeURIComponent(k),{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "KV Storage",
    desc: "Key-value namespaces with Put / Edit / Delete CRUD and optional TTL.",
    activeNav: "kv",
    section: "Storage & Databases",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Namespace", "Key", "Value", "Updated", "Actions"],
    rowsHtml: items.map((i) => `<tr><td class="v8-mono"><strong>${escapeHtml(i.namespace)}</strong></td><td class="v8-mono">${escapeHtml(i.key)}</td><td class="v8-mono text-xs">${escapeHtml(i.value.slice(0, 80))}</td><td class="text-xs text-muted">${escapeHtml(i.updatedAt.slice(0, 16).replace("T", " "))}</td><td class="flex gap-2"><button type="button" onclick='editKv(${escapeHtml(JSON.stringify(i.namespace))},${escapeHtml(JSON.stringify(i.key))},${escapeHtml(JSON.stringify(i.value))})' class="v8-btn v8-btn-sm">Edit</button><button type="button" onclick='delKv(${escapeHtml(JSON.stringify(i.namespace))},${escapeHtml(JSON.stringify(i.key))})' class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No KV entries yet — add one above",
    hostname,
  });
}

export function renderDurableObjectsPage(items: DoItem[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Put / Update Durable Object State</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-4" style="align-items:end;"><input id="doNs" class="v8-input v8-mono" placeholder="namespace (counter)"><input id="doId" class="v8-input v8-mono" placeholder="objectId (room-1)"><input id="doK" class="v8-input v8-mono" placeholder="key (count)"><input id="doV" class="v8-input" placeholder="value (1)"></div><button type="button" onclick="putDo()" class="v8-btn v8-btn-primary mt-3">Save Object State</button><p class="text-xs text-muted mt-3">Bind to any Worker via Settings → Bindings (<code>DURABLE_OBJECT</code>) for atomic per-instance state (counters, rooms, rate-limiters).</p></div></section>`;
  const scripts = `<script>
    async function putDo(){const namespace=document.getElementById('doNs').value.trim(),objectId=document.getElementById('doId').value.trim(),key=document.getElementById('doK').value.trim(),value=document.getElementById('doV').value;if(!namespace||!objectId||!key)return alert('All fields required');const r=await fetch('/admin/api/durable-objects',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({namespace,objectId,key,value})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function incDo(ns,oid,k){const r=await fetch('/admin/api/durable-objects/increment',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({namespace:ns,objectId:oid,key:k,delta:1})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function editDo(ns,oid,k,cur){const value=prompt('Edit state '+ns+'/'+oid+'/'+k+':',cur);if(value===null)return;const r=await fetch('/admin/api/durable-objects',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({namespace:ns,objectId:oid,key:k,value})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delDo(ns,oid,k){if(!confirm('Delete state key?'))return;const r=await fetch('/admin/api/durable-objects/'+encodeURIComponent(ns)+'/'+encodeURIComponent(oid)+'/'+encodeURIComponent(k),{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Durable Objects",
    desc: "Stateful actor storage with per-object serialized execution, atomic increment, and Worker bindings.",
    activeNav: "durable-objects",
    section: "Storage & Databases",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Namespace", "Object ID", "Key", "Value", "Actions"],
    rowsHtml: items.map((o) => `<tr><td class="v8-mono">${escapeHtml(o.namespace)}</td><td class="v8-mono"><strong>${escapeHtml(o.objectId)}</strong></td><td class="v8-mono">${escapeHtml(o.key)}</td><td class="v8-mono text-xs">${escapeHtml(o.value.slice(0, 60))}</td><td class="flex gap-2"><button type="button" onclick='incDo(${escapeHtml(JSON.stringify(o.namespace))},${escapeHtml(JSON.stringify(o.objectId))},${escapeHtml(JSON.stringify(o.key))})' class="v8-btn v8-btn-sm">+1</button><button type="button" onclick='editDo(${escapeHtml(JSON.stringify(o.namespace))},${escapeHtml(JSON.stringify(o.objectId))},${escapeHtml(JSON.stringify(o.key))},${escapeHtml(JSON.stringify(o.value))})' class="v8-btn v8-btn-sm">Edit</button><button type="button" onclick='delDo(${escapeHtml(JSON.stringify(o.namespace))},${escapeHtml(JSON.stringify(o.objectId))},${escapeHtml(JSON.stringify(o.key))})' class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No Durable Object state stored yet — add one above",
    hostname,
  });
}

export function renderQueuesPage(msgs: QueueMsg[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Enqueue Message</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-3" style="align-items:end;"><input id="qName" class="v8-input v8-mono" value="default" placeholder="queue name"><input id="qBody" class="v8-input v8-mono" placeholder='{"job":"send-email"}'><button type="button" onclick="enq()" class="v8-btn v8-btn-primary">Enqueue</button></div><button type="button" onclick="pullQ()" class="v8-btn v8-btn-secondary mt-3">Pull one message (30s lease)</button><pre id="qLease" class="v8-mono text-xs"></pre></div></section>`;
  const scripts = `<script>
    async function enq(){const queue=document.getElementById('qName').value.trim(),body=document.getElementById('qBody').value.trim();if(!queue||!body)return alert('Queue & body required');const r=await fetch('/admin/api/queues',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({queue,body})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function pullQ(){const queue=document.getElementById('qName').value.trim();const r=await fetch('/admin/api/queues/'+encodeURIComponent(queue)+'/pull',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({batchSize:1})});const d=await r.json();document.getElementById('qLease').textContent=JSON.stringify(d,null,2);}
    async function ackQ(id){const leaseToken=prompt('Lease token returned by Pull');if(!leaseToken)return;const r=await fetch('/admin/api/queues/'+id+'/ack',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({leaseToken})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delQ(id){if(!confirm('Delete message?'))return;const r=await fetch('/admin/api/queues/'+id,{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Queues",
    desc: "Persistent SQLite queues: enqueue, lease, acknowledge, retry and dead-letter storage. Consumers explicitly pull messages.",
    activeNav: "queues",
    section: "Storage & Databases",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Queue", "Body", "Status", "Created", "Actions"],
    rowsHtml: msgs.map((m) => `<tr><td class="v8-mono"><strong>${escapeHtml(m.queue)}</strong></td><td class="v8-mono text-xs">${escapeHtml(m.body.slice(0, 70))}</td><td><span class="v8-badge ${m.status === "acked" ? "v8-badge-success" : "v8-badge-info"}">${escapeHtml(m.status)}</span></td><td class="text-xs text-muted">${escapeHtml(m.createdAt.slice(0, 16).replace("T", " "))}</td><td class="flex gap-2">${m.status === "leased" ? `<button type="button" onclick="ackQ('${escapeHtml(m.id)}')" class="v8-btn v8-btn-sm">Ack</button>` : ""}<button type="button" onclick="delQ('${escapeHtml(m.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No queue messages yet — enqueue one above",
    hostname,
  });
}

export function renderRoutesPage(routes: RouteRecord[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Add Custom Route</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-4" style="align-items:end;"><input id="rtH" class="v8-input v8-mono" placeholder="app.local"><input id="rtP" class="v8-input v8-mono" value="/*"><input id="rtT" class="v8-input v8-mono" placeholder="hello.ts"><input id="rtProject" class="v8-input" value="default" placeholder="Project ID"><select id="rtType" class="v8-select"><option value="worker">Worker</option><option value="pages">Pages</option></select><select id="rtTLS" class="v8-select"><option value="local">HTTP local</option><option value="caddy-internal">Caddy internal TLS</option><option value="caddy-auto">Caddy public TLS</option><option value="cloudflare">Cloudflare origin HTTP</option></select><a href="/admin/api/routes/caddy-config" class="v8-btn">Export Caddy Config</a><button type="button" onclick="addRt()" class="v8-btn v8-btn-primary">Add Route</button></div></div></section>`;
  const scripts = `<script>
    async function addRt(){const hostname=document.getElementById('rtH').value.trim(),pattern=document.getElementById('rtP').value.trim()||'/*',targetName=document.getElementById('rtT').value.trim();if(!hostname||!targetName)return alert('Hostname & target required');const r=await fetch('/admin/api/routes',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({projectId:document.getElementById('rtProject').value,hostname,pattern,targetType:document.getElementById('rtType').value,targetName,tlsMode:document.getElementById('rtTLS').value})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delRt(id){if(!confirm('Delete route?'))return;const r=await fetch('/admin/api/routes/'+id,{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Routes & Domains",
    desc: "Custom domains and path-based routing for Workers and Pages.",
    activeNav: "routes",
    section: "Networking",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Hostname", "Pattern", "Target", "TLS Mode", "Actions"],
    rowsHtml: routes.map((r) => `<tr><td class="v8-mono">${escapeHtml(r.hostname)}</td><td class="v8-mono">${escapeHtml(r.pattern)}</td><td>${escapeHtml(r.targetType)}: ${escapeHtml(r.targetName)}</td><td><span class="v8-badge v8-badge-neutral">${escapeHtml(r.tlsMode)}</span></td><td><button type="button" onclick="delRt('${escapeHtml(r.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No custom routes configured yet",
    hostname,
  });
}

export function renderTokensPage(tokens: Array<{ id: string; name: string; prefix: string; scopes: string[]; createdAt: string; revokedAt?: string }>, hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Create API Token</h2></div><div class="v8-card-body"><div class="flex gap-2"><input id="tkName" class="v8-input" placeholder="cli-token"><button type="button" onclick="addTk()" class="v8-btn v8-btn-primary">Generate Token</button></div><div id="tkOut" class="mt-3"></div></div></section>`;
  const scripts = `<script>
    async function addTk(){const name=document.getElementById('tkName').value.trim();if(!name)return alert('Token name required');const r=await fetch('/admin/api/tokens',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,scopes:['admin:*']})});const d=await r.json();if(d.success){document.getElementById('tkOut').innerHTML='<div class="v8-alert v8-alert-success">Copy token now (shown once): <code class="v8-mono">'+d.data.token+'</code></div>';}else alert(d.error);}
    async function revTk(id){if(!confirm('Revoke this token?'))return;const r=await fetch('/admin/api/tokens/'+id,{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delTk(id){if(!confirm('Permanently delete this token?'))return;const r=await fetch('/admin/api/tokens/'+encodeURIComponent(id)+'?purge=1',{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "API Tokens",
    desc: "Scoped SHA-256-hashed bearer tokens for CLI and CI/CD automation.",
    activeNav: "api-tokens",
    section: "Security",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Name", "Prefix", "Scopes", "Status", "Actions"],
    rowsHtml: tokens.map((t) => `<tr><td><strong>${escapeHtml(t.name)}</strong></td><td class="v8-mono">${escapeHtml(t.prefix)}...</td><td class="v8-mono text-xs">${escapeHtml(t.scopes.join(", "))}</td><td><span class="v8-badge ${t.revokedAt ? "v8-badge-error" : "v8-badge-success"}">${t.revokedAt ? "Revoked" : "Active"}</span></td><td class="flex gap-2">${t.revokedAt ? "" : `<button type="button" onclick="revTk('${escapeHtml(t.id)}')" class="v8-btn v8-btn-sm">Revoke</button>`}<button type="button" onclick="delTk('${escapeHtml(t.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No API tokens created yet",
    hostname,
  });
}

export function renderSecretsPage(secrets: Array<{ projectId: string; environment: string; key: string; version: number; maskedValue: string }>, hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Store / Rotate Encrypted Secret</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-4" style="align-items:end;"><input id="secP" class="v8-input" value="default" placeholder="projectId"><input id="secK" class="v8-input v8-mono" placeholder="SECRET_KEY"><input id="secV" type="password" class="v8-input" placeholder="secret value"><button type="button" onclick="addSec()" class="v8-btn v8-btn-primary">Encrypt & Save</button></div></div></section>`;
  const scripts = `<script>
    async function addSec(){const projectId=document.getElementById('secP').value.trim()||'default',key=document.getElementById('secK').value.trim(),value=document.getElementById('secV').value;if(!key||!value)return alert('Key & value required');const r=await fetch('/admin/api/secrets',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({projectId,environment:'production',key,value})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delSec(p,e,k){if(!confirm('Delete secret '+k+'?'))return;const r=await fetch('/admin/api/secrets/'+encodeURIComponent(p)+'/'+encodeURIComponent(e)+'/'+encodeURIComponent(k),{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Secrets",
    desc: "AES-256-GCM encrypted secrets at rest — values are never exposed in UI or API responses.",
    activeNav: "secrets",
    section: "Security",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Project", "Environment", "Key", "Value", "Version", "Actions"],
    rowsHtml: secrets.map((s) => `<tr><td class="v8-mono text-xs">${escapeHtml(s.projectId)}</td><td><span class="v8-badge v8-badge-info">${escapeHtml(s.environment)}</span></td><td class="v8-mono"><strong>${escapeHtml(s.key)}</strong></td><td class="v8-mono text-muted">${escapeHtml(s.maskedValue)}</td><td>v${s.version}</td><td><button type="button" onclick="delSec('${escapeHtml(s.projectId)}','${escapeHtml(s.environment)}','${escapeHtml(s.key)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No encrypted secrets stored yet",
    hostname,
  });
}

export function renderAuditPage(events: AuditEvent[], hostname?: string): string {
  const extraTopHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("trash", 15)}Audit Log Maintenance</h2><button type="button" onclick="clearAudit()" class="v8-btn v8-btn-danger v8-btn-sm">Clear Audit Logs</button></div></section>`;
  const scripts = `<script>async function clearAudit(){if(!confirm('Clear all audit logs?'))return;const r=await fetch('/admin/api/audit',{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}</script>`;
  return renderSimpleTablePage({
    title: "Audit Logs",
    desc: "Structured administrative audit trail with automatic secret redaction, search, filter, paging, and clear.",
    activeNav: "audit-logs",
    section: "Security",
    extraTopHtml,
    scripts,
    columns: ["Timestamp", "Actor", "Action", "Resource", "Status"],
    rowsHtml: events.map((e) => `<tr><td class="v8-mono text-xs">${escapeHtml(e.timestamp)}</td><td>${escapeHtml(e.actor)}</td><td class="v8-mono text-sm">${escapeHtml(e.action)}</td><td class="v8-mono text-sm">${escapeHtml(e.resource)}</td><td><span class="v8-badge ${e.status === "success" ? "v8-badge-success" : "v8-badge-error"}">${escapeHtml(e.status)}</span></td></tr>`).join(""),
    emptyTitle: "No audit events recorded yet",
    hostname,
  });
}

export function renderObservabilityPage(
  summary: { totalRequests: number; errorCount: number; errors4xx?: number; errors5xx?: number; avgLatencyMs: number; p95LatencyMs?: number; p99LatencyMs?: number },
  events: TelemetryEvent[],
  hostname?: string,
  extra?: {
    timeSeries?: {
      range: string;
      from: string;
      to: string;
      p50LatencyMs: number;
      p95LatencyMs: number;
      p99LatencyMs: number;
      buckets: Array<{ bucketStart: string; requests: number; errors4xx: number; errors5xx: number; p95LatencyMs: number }>;
    };
    poolMetrics?: {
      coldStarts: number;
      warmHits: number;
      activeInvocations: number;
      poolSize: number;
      maxPoolSize: number;
      crashedReaped: number;
      cpuMetricSupport: string;
    };
  },
): string {
  const ts = extra?.timeSeries;
  const activeRange = ts?.range || "1h";
  const seriesBuckets = ts?.buckets?.length ? ts.buckets : [{ bucketStart: new Date().toISOString(), requests: 0, errors4xx: 0, errors5xx: 0, p95LatencyMs: 0 }];
  const maxReq = Math.max(1, ...seriesBuckets.map((b) => b.requests));
  const denom = Math.max(1, seriesBuckets.length - 1);
  const pts = seriesBuckets.map((b, i) => `${Math.round((i / denom) * 560)},${Math.round(70 - (b.requests / maxReq) * 58)}`).join(" ");
  const rangeLinks = (["1h", "24h", "7d", "30d"] as const)
    .map((r) => `<a href="/admin/observability?range=${r}" class="v8-btn v8-btn-sm ${r === activeRange ? "v8-btn-primary" : ""}">${r}</a>`)
    .join(" ");
  const chartSvg = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("activity", 15)}UTC Time-Bucketed Traffic (${escapeHtml(activeRange)})</h2><div class="flex gap-2" style="align-items:center;">${rangeLinks}<span class="text-xs text-muted">p50: ${ts?.p50LatencyMs ?? 0}ms · p95: ${ts?.p95LatencyMs ?? summary.p95LatencyMs ?? 0}ms · p99: ${ts?.p99LatencyMs ?? summary.p99LatencyMs ?? 0}ms</span></div></div><div class="v8-card-body"><svg viewBox="0 0 560 76" style="width:100%;height:76px;display:block;"><defs><linearGradient id="v8WaveGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#3b82f6" stop-opacity="0.35"/><stop offset="100%" stop-color="#3b82f6" stop-opacity="0.02"/></linearGradient></defs><polygon points="0,76 ${pts} 560,76" fill="url(#v8WaveGrad)"/><polyline points="${pts}" fill="none" stroke="#3b82f6" stroke-width="2.2" stroke-linejoin="round"/></svg><div class="flex" style="justify-content:space-between;margin-top:6px;"><span class="text-xs text-muted v8-mono">${escapeHtml((ts?.from || "").slice(0, 16).replace("T", " "))} UTC</span><span class="text-xs text-muted">Monotonic SQLite WAL telemetry · ${seriesBuckets.length} UTC buckets</span><span class="text-xs text-muted v8-mono">${escapeHtml((ts?.to || "").slice(0, 16).replace("T", " "))} UTC</span></div></div></section>`;

  const pm = extra?.poolMetrics;
  const poolCard = pm
    ? `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("cpu", 15)}Warm Workerd Runtime Pool</h2><span class="v8-badge v8-badge-info">CPU: ${escapeHtml(pm.cpuMetricSupport)}</span></div><div class="v8-card-body"><div class="v8-grid v8-grid-4"><div><div class="text-xs text-muted">Warm Hits</div><div class="v8-mono"><strong>${pm.warmHits}</strong></div></div><div><div class="text-xs text-muted">Cold Starts</div><div class="v8-mono"><strong>${pm.coldStarts}</strong></div></div><div><div class="text-xs text-muted">Pool Size</div><div class="v8-mono"><strong>${pm.poolSize} / ${pm.maxPoolSize}</strong></div></div><div><div class="text-xs text-muted">Active / Crashed</div><div class="v8-mono"><strong>${pm.activeInvocations} / ${pm.crashedReaped}</strong></div></div></div></div></section>`
    : "";

  const statsHtml = `<div class="v8-grid v8-grid-4 mb-5">
    <div class="v8-stat"><div class="v8-stat-label"><span>Monotonic Requests</span></div><div class="v8-stat-value">${summary.totalRequests}</div></div>
    <div class="v8-stat"><div class="v8-stat-label"><span>Errors (4xx / 5xx)</span></div><div class="v8-stat-value">${summary.errors4xx ?? 0} / ${summary.errors5xx ?? summary.errorCount}</div></div>
    <div class="v8-stat"><div class="v8-stat-label"><span>Avg / P95 Latency</span></div><div class="v8-stat-value">${summary.avgLatencyMs} / ${summary.p95LatencyMs ?? 0} ms</div></div>
    <div class="v8-stat"><div class="v8-stat-label"><span>P99 Latency</span></div><div class="v8-stat-value">${summary.p99LatencyMs ?? 0} ms</div></div>
  </div>${chartSvg}${poolCard}`;
  return renderSimpleTablePage({
    title: "Logs & Metrics",
    desc: "Real SQLite WAL telemetry, UTC time-bucketed analytics, warm Workerd pool stats, and monotonic Prometheus metrics (/metrics).",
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
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("upload", 15)}Create Versioned Deployment Snapshot</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-4" style="align-items:end;"><input id="dpTarget" class="v8-input v8-mono" placeholder="hello.ts"><input id="dpProject" class="v8-input" value="default" placeholder="Project ID"><select id="dpType" class="v8-select"><option value="worker">worker</option><option value="pages">pages</option></select><select id="dpEnv" class="v8-select"><option value="production">production</option><option value="preview">preview</option></select><button type="button" onclick="createDep()" class="v8-btn v8-btn-primary">Create Snapshot</button></div><div class="v8-field mt-3"><label class="v8-label">Optional preview candidate Worker source (not saved to production)</label><textarea id="dpSource" class="v8-input" rows="4"></textarea></div><div class="v8-field"><label class="v8-label">Optional preview Pages ZIP (max 10 MiB)</label><input id="dpZip" type="file" accept=".zip" class="v8-input"></div></div></section>`;
  const scripts = `<script>
    async function createDep(){const targetName=document.getElementById('dpTarget').value.trim(),targetType=document.getElementById('dpType').value,environment=document.getElementById('dpEnv').value;if(!targetName)return alert('Target name required (e.g. hello.ts)');const payload={projectId:document.getElementById('dpProject').value,targetName,targetType,environment};if(environment==='preview'){const source=document.getElementById('dpSource').value,file=document.getElementById('dpZip').files[0];if(targetType==='worker'&&source.trim())payload.source=source;if(targetType==='pages'&&file){if(file.size>10*1024*1024)return alert('Preview ZIP exceeds 10 MiB');payload.zipBase64=await new Promise((resolve,reject)=>{const fr=new FileReader();fr.onload=()=>resolve(String(fr.result).split(',')[1]);fr.onerror=reject;fr.readAsDataURL(file);});}}const r=await fetch('/admin/api/deployments',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    function openPreview(id){const u=new URL(location.href);let host=u.hostname.startsWith("admin.")?u.hostname.slice(6):u.hostname;if(host==="127.0.0.1"||host==="[::1]")host="localhost";u.hostname="preview-"+id+"."+host;u.pathname="/";u.search="";u.hash="";window.open(u.toString(),"_blank","noopener,noreferrer");}
    async function promoteDep(id){if(!confirm("Promote preview to production?"))return;const r=await fetch("/admin/api/deployments/"+id+"/promote",{method:"POST"});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function rollbackDep(id){if(!confirm('Rollback to this deployment version?'))return;const r=await fetch('/admin/api/deployments/'+id+'/rollback',{method:'POST'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delDep(id){if(!confirm('Delete this deployment snapshot?'))return;const r=await fetch('/admin/api/deployments/'+encodeURIComponent(id),{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Deployments",
    desc: "Immutable deployment versions with checksums, preview promotion, and atomic rollback. Auto-recorded on Worker save & Pages upload.",
    activeNav: "deployments",
    section: "Platform Management",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Target", "Version", "Env", "Checksum", "Status", "Created", "Actions"],
    rowsHtml: deployments.map((d) => `<tr><td class="v8-mono"><strong>${escapeHtml(d.targetName)}</strong></td><td>v${d.version}</td><td><span class="v8-badge v8-badge-info">${escapeHtml(d.environment)}</span></td><td class="v8-mono text-xs">${escapeHtml(d.checksum.slice(0, 12))}</td><td><span class="v8-badge ${d.status === "active" ? "v8-badge-success" : "v8-badge-neutral"}">${escapeHtml(d.status)}</span></td><td class="text-xs text-muted">${escapeHtml(d.createdAt.slice(0, 16).replace("T", " "))}</td><td class="flex gap-2">${d.environment === "preview" && d.status === "active" ? `<button type="button" onclick="promoteDep('${escapeHtml(d.id)}')" class="v8-btn v8-btn-sm">Promote</button> <button type="button" onclick="openPreview('${escapeHtml(d.id)}')" class="v8-btn v8-btn-sm">Open preview</button>` : d.status === "active" ? '<span class="text-xs text-muted">Active</span>' : `<button type="button" onclick="rollbackDep('${escapeHtml(d.id)}')" class="v8-btn v8-btn-sm">Rollback</button>`}<button type="button" onclick="delDep('${escapeHtml(d.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No versioned deployments yet — save a Worker or create a snapshot above",
    hostname,
  });
}

export function renderSystemSettingsPage(
  settings: Array<{ key: string; value: string; category: string }>,
  hostname?: string,
): string {
  return renderSimpleTablePage({
    title: "System Settings",
    desc: "Active V8Box Private Edition runtime, storage, and security configuration (read from environment).",
    activeNav: "settings",
    section: "Platform Management",
    columns: ["Category", "Setting", "Active Value"],
    rowsHtml: settings.map((s) => `<tr><td><span class="v8-badge v8-badge-neutral">${escapeHtml(s.category)}</span></td><td><strong>${escapeHtml(s.key)}</strong></td><td class="v8-mono text-sm">${escapeHtml(s.value)}</td></tr>`).join(""),
    emptyTitle: "No settings available",
    hostname,
  });
}

export function renderBackupsPage(backups: BackupManifest[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("hard-drive", 15)}Create Backup Snapshot</h2></div><div class="v8-card-body"><button type="button" onclick="runBk()" class="v8-btn v8-btn-primary">Create Local Backup Now</button></div></section>`;
  const scripts = `<script>async function runBk(){const r=await fetch('/admin/api/backups',{method:'POST'});const d=await r.json();if(d.success){alert(d.data.coverage);location.reload();}else alert(d.error);}async function verifyBk(id){const d=await fetch('/admin/api/backups/'+id+'/verify').then(r=>r.json());alert(JSON.stringify(d.data||d.error));}async function restoreBk(id){if(!confirm('Extract backup into isolated preview directory? Live data is unchanged.'))return;const d=await fetch('/admin/api/backups/'+id+'/restore-preview',{method:'POST'}).then(r=>r.json());alert(JSON.stringify(d.data||d.error));}async function delBk(id){if(!confirm('Delete backup '+id+'?'))return;const d=await fetch('/admin/api/backups/'+encodeURIComponent(id),{method:'DELETE'}).then(r=>r.json());if(d.success)location.reload();else alert(d.error);}</script>`;
  return renderSimpleTablePage({
    title: "Backup & Restore",
    desc: "Manifest-verified local snapshots. Standard remote services require separate backup; restore preview never overwrites live data.",
    activeNav: "backup",
    section: "Platform Management",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Backup ID", "Created", "Files", "Total Size", "Actions"],
    rowsHtml: backups.map((b) => `<tr><td class="v8-mono text-sm"><strong>${escapeHtml(b.id)}</strong></td><td class="text-sm text-muted">${escapeHtml(b.createdAt.slice(0, 19).replace("T", " "))}</td><td>${b.files.length}</td><td>${(b.totalBytes / 1024).toFixed(2)} KB</td><td class="flex gap-2"><button class="v8-btn v8-btn-sm" onclick="verifyBk('${escapeHtml(b.id)}')">Verify</button> <button class="v8-btn v8-btn-sm" onclick="restoreBk('${escapeHtml(b.id)}')">Restore preview</button> <button class="v8-btn v8-btn-danger v8-btn-sm" onclick="delBk('${escapeHtml(b.id)}')">Delete</button></td></tr>`).join(""),
    emptyTitle: "No backups created yet",
    hostname,
  });
}

export function renderUsersPage(users: SafeUserRecord[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Create User</h2></div>
    <div class="v8-card-body">
      <div class="v8-grid v8-grid-4" style="align-items:end;">
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Username</label><input id="uName" class="v8-input" placeholder="developer1"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Password</label><input id="uPass" type="password" class="v8-input" placeholder="min 4 chars"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Role</label><select id="uRole" class="v8-select"><option value="developer">developer</option><option value="admin">admin</option><option value="viewer">viewer</option><option value="owner">owner</option></select></div>
        <div><button type="button" onclick="createUser()" class="v8-btn v8-btn-primary" style="width:100%;">${icon("plus", 14)}Add User</button></div>
      </div>
    </div>
  </section>`;

  const scripts = `<script>
    async function createUser() {
      const username = document.getElementById('uName').value.trim();
      const password = document.getElementById('uPass').value;
      const role = document.getElementById('uRole').value;
      if (!username || !password) return alert('Username and password are required');
      const res = await fetch('/admin/api/users', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password, role }) });
      const data = await res.json();
      if (data.success) location.reload(); else alert(data.error);
    }
    async function deleteUser(id) {
      if (!confirm('Delete this user?')) return;
      const res = await fetch('/admin/api/users/' + id, { method: 'DELETE' });
      const data = await res.json();
      if (data.success) location.reload(); else alert(data.error);
    }
  </script>`;

  return renderSimpleTablePage({
    title: "Users & Access",
    desc: "Multi-user authentication (username + scrypt password) and RBAC workspace isolation.",
    activeNav: "users",
    section: "Security",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Username", "Role", "Workspace", "Created", "Actions"],
    rowsHtml: users.map((u) => `<tr><td class="v8-mono"><strong>${escapeHtml(u.username)}</strong></td><td><span class="v8-badge v8-badge-info">${escapeHtml(u.role)}</span></td><td class="v8-mono text-xs">${escapeHtml(u.workspaceId)}</td><td class="text-xs text-muted">${escapeHtml(u.createdAt.slice(0, 16).replace("T", " "))}</td><td>${u.username === "admin" ? '<span class="text-xs text-muted">Primary</span>' : `<button type="button" onclick="deleteUser('${escapeHtml(u.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button>`}</td></tr>`).join(""),
    emptyTitle: "No users found",
    hostname,
  });
}

export function renderWorkflowsPage(runs: WorkflowRunRecord[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("play", 15)}Trigger Connected Workflow</h2></div><div class="v8-card-body">
    <div class="v8-grid v8-grid-4 mb-3" style="align-items:end;">
      <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Workflow Name</label><input id="wfName" class="v8-input" placeholder="sync-pipeline"></div>
      <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Action Target</label><select id="wfAction" class="v8-select"><option value="kv">KV Storage (Write &amp; Verify)</option><option value="queue">Queues (Enqueue Job)</option><option value="worker">Worker (Invoke /fn/&lt;name&gt;)</option><option value="demo">Built-in Demo</option></select></div>
      <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Target (ns:key / queue / worker)</label><input id="wfTarget" class="v8-input v8-mono" placeholder="workflows:last_run"></div>
      <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Payload (optional)</label><input id="wfPayload" class="v8-input v8-mono" placeholder='{"ok":true}'></div>
    </div>
    <button type="button" onclick="runWf()" class="v8-btn v8-btn-primary">${icon("play", 14)}Run Workflow</button>
  </div></section>
  <section id="wfOutPanel" class="v8-card mb-5" style="display:none;">
    <div class="v8-card-header"><h2 class="v8-card-title" id="wfOutTitle">${icon("terminal", 15)}Workflow Step Output</h2><button type="button" onclick="document.getElementById('wfOutPanel').style.display='none'" class="v8-btn v8-btn-sm">Close</button></div>
    <div class="v8-card-body"><pre id="wfOutBody" class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:12px 14px;border-radius:6px;margin:0;overflow-x:auto;white-space:pre-wrap;"></pre></div>
  </section>`;
  const scripts = `<script>
    const WF_DATA = ${JSON.stringify(runs).replaceAll("<", "\\u003c")};
    async function runWf(){
      const name=document.getElementById('wfName').value.trim()||'sample-workflow';
      const action=document.getElementById('wfAction').value;
      const target=document.getElementById('wfTarget').value.trim();
      const payload=document.getElementById('wfPayload').value.trim();
      const r=await fetch('/admin/api/workflows',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,action,target,payload})});
      const d=await r.json();
      if(d.success)location.reload();else alert(d.error);
    }
    function viewWf(id){
      const w=WF_DATA.find(x=>x.id===id);
      const panel=document.getElementById('wfOutPanel');
      document.getElementById('wfOutTitle').textContent='Workflow Output: '+(w?w.name:id);
      document.getElementById('wfOutBody').textContent=JSON.stringify(w?w.steps:[],null,2);
      panel.style.display='';
      panel.scrollIntoView({behavior:'smooth'});
    }
    async function editWf(id,currentName){const name=prompt('New workflow name:',currentName);if(!name||!name.trim())return;const r=await fetch('/admin/api/workflows/'+encodeURIComponent(id),{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name.trim()})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delWf(id){if(!confirm('Delete this workflow run?'))return;const r=await fetch('/admin/api/workflows/'+encodeURIComponent(id),{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Workflows",
    desc: "Durable multi-step execution pipelines connected to KV Storage, Queues, and Workers with persisted step outputs.",
    activeNav: "workflows",
    section: "Compute",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Workflow", "Target", "Steps", "Status", "Updated", "Actions"],
    rowsHtml: runs.map((r) => `<tr><td class="v8-mono"><strong>${escapeHtml(r.name)}</strong></td><td class="v8-mono text-xs">${escapeHtml(r.action ? `${r.action}${r.target ? `: ${r.target}` : ""}` : "demo")}</td><td>${r.steps.length} steps</td><td><span class="v8-badge ${r.status === "completed" ? "v8-badge-success" : r.status === "failed" ? "v8-badge-error" : "v8-badge-info"}">${escapeHtml(r.status)}</span></td><td class="text-xs text-muted">${escapeHtml(r.updatedAt.slice(0, 19).replace("T", " "))}</td><td class="flex gap-2"><button type="button" onclick='viewWf(${escapeHtml(JSON.stringify(r.id))})' class="v8-btn v8-btn-sm">Output</button><button type="button" onclick='editWf(${escapeHtml(JSON.stringify(r.id))},${escapeHtml(JSON.stringify(r.name))})' class="v8-btn v8-btn-sm">Edit</button><button type="button" onclick='delWf(${escapeHtml(JSON.stringify(r.id))})' class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No workflow runs recorded yet",
    hostname,
  });
}

export function renderContainersPage(items: ContainerWorkload[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5">
    <div class="v8-card-header">
      <h2 class="v8-card-title">${icon("lock", 15)}SSH Deploy Key (for Private Git SSH: git@github.com:...)</h2>
      <button type="button" onclick="genSshKey()" class="v8-btn v8-btn-sm">${icon("plus", 13)}Generate / Show Public Key</button>
    </div>
    <div class="v8-card-body">
      <pre id="sshPubOut" class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:10px 12px;border-radius:6px;margin:0;overflow-x:auto;">Click "Generate / Show Public Key", then add it to GitHub/GitLab/Forgejo → Settings → Deploy Keys.</pre>
    </div>
  </section>
  <section class="v8-card mb-5" id="containerFormCard">
    <div class="v8-card-header"><h2 class="v8-card-title" id="cFormTitle">${icon("upload", 15)}Deploy Container (Git Repository or Docker Image)</h2></div>
    <div class="v8-card-body">
      <input type="hidden" id="cEditId" value="">
      <div class="v8-grid v8-grid-4 mb-3">
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Source Type</label><select id="cType" class="v8-select" onchange="toggleCSrc()"><option value="git">Git Repository (Railnix-style)</option><option value="image">Docker Image</option></select></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Service Name</label><input id="cName" class="v8-input" placeholder="my-app"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Port</label><input id="cPort" type="number" class="v8-input" value="3000"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Branch (Git)</label><input id="cBranch" class="v8-input v8-mono" value="main"></div>
      </div>
      <div class="v8-grid v8-grid-2 mb-3">
        <div id="cGitWrap" class="v8-field" style="margin-bottom:0;"><label class="v8-label">Git Repository URL</label><input id="cGit" class="v8-input v8-mono" placeholder="https://github.com/user/repo.git"></div>
        <div id="cImgWrap" class="v8-field" style="margin-bottom:0;display:none;"><label class="v8-label">Docker Image</label><input id="cImg" class="v8-input v8-mono" placeholder="nginx:alpine"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Build / Start Command (optional)</label><input id="cCmd" class="v8-input v8-mono" placeholder="npm install && npm run build"></div>
      </div>
      <div class="flex gap-2">
        <button type="button" id="cSubmitBtn" onclick="saveC()" class="v8-btn v8-btn-primary">${icon("plus", 14)}Register & Save Service</button>
        <button type="button" id="cCancelBtn" onclick="cancelEditC()" class="v8-btn" style="display:none;">Cancel Edit</button>
      </div>
    </div>
  </section>`;
  const logsPanelHtml = `<section id="cLogsPanel" class="v8-card mb-5" style="display:none;">
    <div class="v8-card-header">
      <h2 class="v8-card-title" id="cLogsTitle">${icon("terminal", 15)}Deployment Logs</h2>
      <button type="button" onclick="document.getElementById('cLogsPanel').style.display='none'" class="v8-btn v8-btn-sm">Close</button>
    </div>
    <div class="v8-card-body">
      <pre id="cLogsBody" class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:12px 14px;border-radius:6px;margin:0;overflow-x:auto;white-space:pre-wrap;"></pre>
    </div>
  </section>`;
  const scripts = `<script>
    const CONTAINERS_DATA = ${JSON.stringify(items).replaceAll("<", "\\u003c")};
    async function genSshKey(){
      const r=await fetch('/admin/api/containers/ssh-key',{method:'POST'});
      const d=await r.json();
      document.getElementById('sshPubOut').textContent=d.success?(d.data.publicKey||'No key'):('Error: '+d.error);
    }
    function toggleCSrc(){const t=document.getElementById('cType').value;document.getElementById('cGitWrap').style.display=t==='git'?'':'none';document.getElementById('cImgWrap').style.display=t==='image'?'':'none';}
    function editC(id){
      const c=CONTAINERS_DATA.find(x=>x.id===id);
      if(!c)return;
      document.getElementById('cEditId').value=c.id;
      document.getElementById('cType').value=c.sourceType||'image';
      toggleCSrc();
      document.getElementById('cName').value=c.name||'';
      document.getElementById('cPort').value=c.port||3000;
      document.getElementById('cBranch').value=c.branch||'main';
      document.getElementById('cGit').value=c.gitUrl||'';
      document.getElementById('cImg').value=c.image||'';
      document.getElementById('cCmd').value=c.buildCommand||'';
      document.getElementById('cFormTitle').textContent='Edit Container Service: '+c.name;
      document.getElementById('cSubmitBtn').textContent='Update Service';
      document.getElementById('cCancelBtn').style.display='';
      document.getElementById('containerFormCard').scrollIntoView({behavior:'smooth'});
    }
    function cancelEditC(){
      document.getElementById('cEditId').value='';
      document.getElementById('cName').value='';
      document.getElementById('cGit').value='';
      document.getElementById('cImg').value='';
      document.getElementById('cCmd').value='';
      document.getElementById('cFormTitle').textContent='Deploy Container (Git Repository or Docker Image)';
      document.getElementById('cSubmitBtn').textContent='Register & Save Service';
      document.getElementById('cCancelBtn').style.display='none';
    }
    async function saveC(){
      const editId=document.getElementById('cEditId').value.trim();
      const sourceType=document.getElementById('cType').value,name=document.getElementById('cName').value.trim(),port=Number(document.getElementById('cPort').value||3000),gitUrl=document.getElementById('cGit').value.trim(),branch=document.getElementById('cBranch').value.trim()||'main',image=document.getElementById('cImg').value.trim(),buildCommand=document.getElementById('cCmd').value.trim();
      if(!name)return alert('Service name required');
      if(sourceType==='git'&&!gitUrl)return alert('Git URL required');
      if(sourceType==='image'&&!image)return alert('Docker image required');
      const url=editId?('/admin/api/containers/'+editId):'/admin/api/containers';
      const method=editId?'PUT':'POST';
      const r=await fetch(url,{method,headers:{'Content-Type':'application/json'},body:JSON.stringify({name,sourceType,gitUrl,branch,image,buildCommand,port})});
      const d=await r.json();
      if(d.success)location.reload();else alert(d.error);
    }
    async function deployC(id){
      showToast('Deploying container...', 'info');
      const r=await fetch('/admin/api/containers/'+id+'/deploy',{method:'POST'});
      const d=await r.json();
      if(d.success){showToast('Deploy succeeded!', 'success');location.reload();}else alert('Deploy error: '+d.error);
    }
    function viewLogsC(id){
      const c=CONTAINERS_DATA.find(x=>x.id===id);
      const panel=document.getElementById('cLogsPanel');
      const title=document.getElementById('cLogsTitle');
      const body=document.getElementById('cLogsBody');
      if(!panel||!body)return;
      title.textContent='Deployment Logs: '+(c?c.name:id);
      body.textContent=(c && c.lastLog) ? c.lastLog : 'No deployment logs yet. Click Deploy first.';
      panel.style.display='';
      panel.scrollIntoView({behavior:'smooth'});
    }
    async function delC(id){if(!confirm('Delete container service?'))return;const r=await fetch('/admin/api/containers/'+id,{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Containers (Git SSH/HTTPS & Image)",
    desc: "Service registry & source deployment via Git (HTTPS/SSH Deploy Key) or Docker Image. Optional live Docker-socket runner can be attached separately.",
    activeNav: "containers",
    section: "Compute",
    extraTopHtml: formHtml + logsPanelHtml,
    scripts,
    columns: ["Service", "Source", "Port", "Status", "Last Deploy", "Actions"],
    rowsHtml: items.map((c) => `<tr><td><strong>${escapeHtml(c.name)}</strong></td><td class="v8-mono text-xs">${c.sourceType === "git" ? `${escapeHtml(c.gitUrl || "-")} (${escapeHtml(c.branch || "main")})` : escapeHtml(c.image)}</td><td class="v8-mono">${c.port}</td><td><span class="v8-badge ${c.status === "running" ? "v8-badge-success" : c.status === "failed" ? "v8-badge-error" : "v8-badge-neutral"}">${escapeHtml(c.status)}</span></td><td class="text-xs text-muted">${escapeHtml(c.lastDeployAt ? c.lastDeployAt.slice(0, 16).replace("T", " ") : "Never")}</td><td class="flex gap-2"><button type="button" onclick="deployC('${escapeHtml(c.id)}')" class="v8-btn v8-btn-primary v8-btn-sm">Deploy</button><button type="button" onclick="viewLogsC('${escapeHtml(c.id)}')" class="v8-btn v8-btn-sm">Logs</button><button type="button" onclick="editC('${escapeHtml(c.id)}')" class="v8-btn v8-btn-sm">Edit</button><button type="button" onclick="delC('${escapeHtml(c.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No container services yet — deploy from Git or Docker image above",
    hostname,
  });
}

export function renderVectorPage(namespaces: Array<{ namespace: string; count: number }>, hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Upsert Vector</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-4" style="align-items:end;"><input id="vNs" class="v8-input" placeholder="namespace (docs)"><input id="vId" class="v8-input" placeholder="id (doc-1)"><input id="vVals" class="v8-input v8-mono" placeholder="[1, 0, 0]"><button type="button" onclick="addV()" class="v8-btn v8-btn-primary">Upsert</button></div></div></section>
  <section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("search", 15)}Cosine Similarity Query</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-4" style="align-items:end;"><input id="vQNs" class="v8-input" placeholder="namespace (docs)"><input id="vQVals" class="v8-input v8-mono" placeholder="[0.1, 0.5, 0.9]"><input id="vQTopK" type="number" class="v8-input" value="5" min="1" max="50"><button type="button" onclick="queryV()" class="v8-btn v8-btn-secondary">Search Vectors</button></div><pre id="vQOut" class="v8-mono text-xs mt-3" style="background:var(--bg-code);color:var(--text-code);padding:10px 12px;border-radius:6px;display:none;overflow-x:auto;"></pre></div></section>`;
  const scripts = `<script>
    async function addV(){const namespace=document.getElementById('vNs').value.trim(),id=document.getElementById('vId').value.trim();let values;try{values=JSON.parse(document.getElementById('vVals').value);}catch{return alert('Invalid JSON array');}const r=await fetch('/admin/api/vector',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({namespace,id,values})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function queryV(){const namespace=document.getElementById('vQNs').value.trim()||'default',topK=Number(document.getElementById('vQTopK').value||5);let values;try{values=JSON.parse(document.getElementById('vQVals').value);}catch{return alert('Invalid JSON array');}const r=await fetch('/admin/api/vector/query',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({namespace,values,topK})});const d=await r.json();const out=document.getElementById('vQOut');out.style.display='block';out.textContent=JSON.stringify(d.data||d.error,null,2);}
    async function delV(ns){if(!confirm('Delete vector namespace '+ns+'?'))return;const r=await fetch('/admin/api/vector/'+encodeURIComponent(ns),{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Vector Database",
    desc: "Local cosine-similarity vector index for RAG and semantic search.",
    activeNav: "vector",
    section: "Storage & Databases",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Namespace", "Vectors", "Metric", "Actions"],
    rowsHtml: namespaces.map((n) => `<tr><td class="v8-mono"><strong>${escapeHtml(n.namespace)}</strong></td><td>${n.count}</td><td>Cosine Similarity</td><td><button type="button" onclick="delV('${escapeHtml(n.namespace)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No vector namespaces indexed yet",
    hostname,
  });
}

export function renderAiGatewayPage(providers: SafeAiProviderConfig[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Add AI Provider (Cloudflare, OpenRouter, YetaAI, Gemini, Anthropic, OpenAI, Ollama)</h2></div>
    <div class="v8-card-body">
      <div class="v8-grid v8-grid-3 mb-3">
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Provider</label>
          <select id="aiProv" class="v8-select" onchange="fillAiDefaults()">
            <option value="cloudflare">Cloudflare Workers AI</option>
            <option value="openrouter">OpenRouter</option>
            <option value="yetaai">YetaAI</option>
            <option value="gemini">Google Gemini</option>
            <option value="anthropic">Anthropic (Claude)</option>
            <option value="openai">OpenAI</option>
            <option value="ollama">Ollama (Local)</option>
            <option value="llama.cpp">llama.cpp (Local)</option>
            <option value="openai-compatible">OpenAI-Compatible Custom</option>
          </select>
        </div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Display Name</label><input id="aiName" class="v8-input" placeholder="My OpenRouter / Gemini"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Default Model</label><input id="aiMod" class="v8-input v8-mono" value="@cf/meta/llama-3.1-8b-instruct"></div>
      </div>
      <div class="v8-grid v8-grid-3 mb-3">
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">API Base URL</label><input id="aiEnd" class="v8-input v8-mono" value="https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/v1"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">Account ID (Cloudflare only)</label><input id="aiAcc" class="v8-input v8-mono" placeholder="optional"></div>
        <div class="v8-field" style="margin-bottom:0;"><label class="v8-label">API Token / Key (Encrypted AES-256-GCM)</label><input id="aiKey" type="password" class="v8-input v8-mono" placeholder="sk-... / Bearer token"></div>
      </div>
      <button type="button" onclick="addAi()" class="v8-btn v8-btn-primary">${icon("plus", 14)}Save AI Provider</button>
    </div>
  </section>`;

  const scripts = `<script>
    const AI_DEFAULTS = {
      cloudflare: ['https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/v1', '@cf/meta/llama-3.1-8b-instruct'],
      openrouter: ['https://openrouter.ai/api/v1', 'openai/gpt-4o-mini'],
      yetaai: ['https://api.yeta.ai/v1', 'gpt-4o-mini'],
      gemini: ['https://generativelanguage.googleapis.com/v1beta/openai', 'gemini-2.0-flash'],
      anthropic: ['https://api.anthropic.com/v1', 'claude-3-5-sonnet-latest'],
      openai: ['https://api.openai.com/v1', 'gpt-4o-mini'],
      ollama: ['http://localhost:11434/v1', 'llama3.2'],
      'llama.cpp': ['http://localhost:8081/v1', 'local-model'],
      'openai-compatible': ['http://localhost:8001/v1', 'default']
    };
    function fillAiDefaults() {
      const p = document.getElementById('aiProv').value;
      const d = AI_DEFAULTS[p] || AI_DEFAULTS['openai-compatible'];
      document.getElementById('aiEnd').value = d[0];
      document.getElementById('aiMod').value = d[1];
    }
    async function addAi() {
      const provider = document.getElementById('aiProv').value;
      const name = document.getElementById('aiName').value.trim() || provider;
      const endpoint = document.getElementById('aiEnd').value.trim();
      const defaultModel = document.getElementById('aiMod').value.trim();
      const accountId = document.getElementById('aiAcc').value.trim();
      const apiKey = document.getElementById('aiKey').value.trim();
      const r = await fetch('/admin/api/ai-gateway', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, provider, endpoint, defaultModel, accountId, apiKey, enabled: true })
      });
      const d = await r.json();
      if (d.success) location.reload(); else alert(d.error);
    }
    async function delAi(id) {
      if (!confirm('Delete this AI provider?')) return;
      const r = await fetch('/admin/api/ai-gateway/' + id, { method: 'DELETE' });
      const d = await r.json();
      if (d.success) location.reload(); else alert(d.error);
    }
  </script>`;

  return renderSimpleTablePage({
    title: "AI Gateway",
    desc: "Unified LLM gateway compatible with Cloudflare, OpenRouter, YetaAI, Gemini, Anthropic, OpenAI, and local Ollama/llama.cpp.",
    activeNav: "ai-gateway",
    section: "AI & Automation",
    extraTopHtml: formHtml,
    scripts,
    columns: ["Name", "Provider", "Endpoint", "Model", "API Key", "Actions"],
    rowsHtml: providers.map((p) => `<tr><td><strong>${escapeHtml(p.name)}</strong></td><td><span class="v8-badge v8-badge-info">${escapeHtml(p.provider)}</span></td><td class="v8-mono text-xs">${escapeHtml(p.endpoint)}</td><td class="v8-mono text-xs">${escapeHtml(p.defaultModel)}</td><td><span class="v8-badge ${p.hasApiKey ? "v8-badge-success" : "v8-badge-neutral"}">${p.hasApiKey ? "Encrypted" : "None"}</span></td><td><button type="button" onclick="delAi('${escapeHtml(p.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No AI providers configured yet",
    hostname,
  });
}

export function renderWorkersAiPage(providers: SafeAiProviderConfig[], hostname?: string): string {
  const options = providers.map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.provider)} · ${escapeHtml(p.defaultModel)})</option>`).join("");
  const addHtml = `<section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Add Workers AI Model / Provider</h2></div>
    <div class="v8-card-body">
      <div class="v8-grid v8-grid-4" style="align-items:end;">
        <select id="wProv" class="v8-select"><option value="cloudflare">Cloudflare</option><option value="openrouter">OpenRouter</option><option value="yetaai">YetaAI</option><option value="gemini">Gemini</option><option value="anthropic">Anthropic</option><option value="openai">OpenAI</option><option value="ollama">Ollama</option></select>
        <input id="wName" class="v8-input" placeholder="Display Name">
        <input id="wMod" class="v8-input v8-mono" placeholder="Model ID">
        <input id="wKey" type="password" class="v8-input v8-mono" placeholder="API Key / Token">
      </div>
      <button type="button" onclick="addWai()" class="v8-btn v8-btn-primary mt-3">${icon("plus", 14)}Add Model</button>
    </div>
  </section>`;
  const testHtml = providers.length === 0 ? "" : `<section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("sparkles", 15)}Test AI Inference</h2></div>
    <div class="v8-card-body">
      <div class="v8-field"><label class="v8-label">Select Model</label><select id="waiProv" class="v8-select">${options}</select></div>
      <div class="v8-field"><label class="v8-label">Prompt</label><textarea id="waiPrompt" rows="2" class="v8-textarea" placeholder="Say hello from V8Box!"></textarea></div>
      <button type="button" onclick="runWai()" class="v8-btn v8-btn-primary">${icon("play", 14)}Run Inference</button>
      <pre id="waiOut" class="v8-mono text-xs mt-3" style="background:var(--bg-code);color:var(--text-code);padding:12px;border-radius:6px;display:none;overflow-x:auto;"></pre>
    </div>
  </section>`;
  const sampleModel = providers[0]?.defaultModel || "@cf/meta/llama-3.1-8b-instruct";
  const sampleCode = `export default {\n  async fetch(request: Request, env: any) {\n    const url = new URL(request.url);\n    const prompt = url.searchParams.get("q") || "Halo dari V8Box Workers AI!";\n    const result = await env.AI.run(${JSON.stringify(sampleModel)}, {\n      messages: [{ role: "user", content: prompt }],\n    });\n    return Response.json(result);\n  },\n};`;
  const snippetHtml = `<section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("code", 15)}Use Workers AI in a Worker Script (<code>env.AI.run</code>)</h2><div class="flex gap-2"><button type="button" onclick="copyWaiSnippet()" class="v8-btn v8-btn-sm">Copy Snippet</button><a href="/admin/workers" class="v8-btn v8-btn-primary v8-btn-sm">Open Workers Editor</a></div></div>
    <div class="v8-card-body">
      <p class="text-xs text-muted mb-3">Workers AI menyediakan katalog model yang dipanggil dari script Worker melalui binding <code>AI</code>. Buat atau edit script di halaman <strong>Workers</strong>, tambahkan binding <code>AI</code>, lalu gunakan contoh berikut:</p>
      <pre id="waiSnippet" class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:12px;border-radius:6px;overflow-x:auto;">${escapeHtml(sampleCode)}</pre>
    </div>
  </section>`;
  const scripts = `<script>
    function copyWaiSnippet(){const t=document.getElementById('waiSnippet').textContent||'';navigator.clipboard?.writeText(t).then(()=>alert('Snippet copied!')).catch(()=>prompt('Copy snippet:',t));}
    async function addWai(){const provider=document.getElementById('wProv').value,name=document.getElementById('wName').value.trim()||provider,defaultModel=document.getElementById('wMod').value.trim(),apiKey=document.getElementById('wKey').value.trim();const r=await fetch('/admin/api/ai-gateway',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,provider,defaultModel,apiKey,enabled:true})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function editWai(id,curModel){const defaultModel=prompt('Edit Model ID:',curModel);if(!defaultModel)return;const apiKey=prompt('New API Key (leave empty to keep existing):','')||'';const r=await fetch('/admin/api/ai-gateway/'+id,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify({defaultModel,apiKey:apiKey||undefined})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function delWai(id){if(!confirm('Delete this Workers AI model?'))return;const r=await fetch('/admin/api/ai-gateway/'+id,{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function runWai(){const providerId=document.getElementById('waiProv').value,prompt=document.getElementById('waiPrompt').value.trim();if(!prompt)return alert('Enter prompt');const out=document.getElementById('waiOut');out.style.display='block';out.textContent='Calling provider...';const r=await fetch('/admin/api/ai-gateway/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({providerId,prompt})});const d=await r.json();out.textContent=JSON.stringify(d,null,2);}
  </script>`;
  return renderSimpleTablePage({
    title: "Workers AI",
    desc: "Manage AI models (Add / Edit / Delete) and run live inference via configured providers.",
    activeNav: "workers-ai",
    section: "AI & Automation",
    extraTopHtml: snippetHtml + addHtml + testHtml,
    scripts,
    columns: ["Model", "Provider", "Type", "API Key", "Actions"],
    rowsHtml: providers.map((p) => `<tr><td class="v8-mono"><strong>${escapeHtml(p.defaultModel)}</strong></td><td>${escapeHtml(p.name)}</td><td><span class="v8-badge v8-badge-info">${escapeHtml(p.provider)}</span></td><td><span class="v8-badge ${p.hasApiKey ? "v8-badge-success" : "v8-badge-neutral"}">${p.hasApiKey ? "Encrypted" : "None"}</span></td><td class="flex gap-2"><button type="button" onclick="editWai('${escapeHtml(p.id)}','${escapeHtml(p.defaultModel)}')" class="v8-btn v8-btn-sm">Edit</button><button type="button" onclick="delWai('${escapeHtml(p.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No Workers AI models configured yet",
    hostname,
  });
}

export function renderBrowserAutomationPage(jobs: BrowserJobRecord[], hostname?: string): string {
  const formHtml = `<section class="v8-card mb-5"><div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Queue Browser Job</h2></div><div class="v8-card-body"><div class="v8-grid v8-grid-3" style="align-items:end;"><input id="bUrl" class="v8-input v8-mono" placeholder="https://example.com"><select id="bAct" class="v8-select"><option value="scrape">scrape</option><option value="screenshot">screenshot</option><option value="pdf">pdf</option></select><button type="button" onclick="addB()" class="v8-btn v8-btn-primary">Queue Job</button></div></div></section>
  <section id="bResPanel" class="v8-card mb-5" style="display:none;"><div class="v8-card-header"><h2 class="v8-card-title" id="bResTitle">${icon("terminal", 15)}Browser Job Result</h2><button type="button" onclick="document.getElementById('bResPanel').style.display='none'" class="v8-btn v8-btn-sm">Close</button></div><div class="v8-card-body"><pre id="bResBody" class="v8-mono text-xs" style="background:var(--bg-code);color:var(--text-code);padding:12px 14px;border-radius:6px;margin:0;overflow-x:auto;white-space:pre-wrap;"></pre></div></section>`;
  const scripts = `<script>
    const BROWSER_JOBS = ${JSON.stringify(jobs).replaceAll("<", "\\u003c")};
    async function addB(){const url=document.getElementById('bUrl').value.trim(),action=document.getElementById('bAct').value;if(!url)return alert('URL required');const r=await fetch('/admin/api/browser',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,action})});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    async function runB(id){showToast('Running browser job...', 'info');const r=await fetch('/admin/api/browser/'+encodeURIComponent(id)+'/run',{method:'POST'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
    function viewB(id){const j=BROWSER_JOBS.find(x=>x.id===id);const p=document.getElementById('bResPanel');document.getElementById('bResTitle').textContent='Job Result: '+(j?j.url:id);document.getElementById('bResBody').textContent=(j&&j.result)?j.result:'No result yet. Click Run first.';p.style.display='';p.scrollIntoView({behavior:'smooth'});}
    async function delB(id){if(!confirm('Delete browser job?'))return;const r=await fetch('/admin/api/browser/'+id,{method:'DELETE'});const d=await r.json();if(d.success)location.reload();else alert(d.error);}
  </script>`;
  return renderSimpleTablePage({
    title: "Browser Automation",
    desc: "Queue and execute HTTP/HTML scrape & inspection jobs with persisted results.",
    activeNav: "browser-auto",
    section: "AI & Automation",
    extraTopHtml: formHtml,
    scripts,
    columns: ["URL", "Action", "Status", "Created", "Actions"],
    rowsHtml: jobs.map((j) => `<tr><td class="v8-mono text-sm">${escapeHtml(j.url)}</td><td><span class="v8-badge v8-badge-info">${escapeHtml(j.action)}</span></td><td><span class="v8-badge ${j.status === "completed" ? "v8-badge-success" : j.status === "failed" ? "v8-badge-error" : "v8-badge-neutral"}">${escapeHtml(j.status)}</span></td><td class="text-xs text-muted">${escapeHtml(j.createdAt.slice(0, 19).replace("T", " "))}</td><td class="flex gap-2"><button type="button" onclick="runB('${escapeHtml(j.id)}')" class="v8-btn v8-btn-primary v8-btn-sm">Run</button><button type="button" onclick="viewB('${escapeHtml(j.id)}')" class="v8-btn v8-btn-sm">Result</button><button type="button" onclick="delB('${escapeHtml(j.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No browser automation jobs queued yet",
    hostname,
  });
}

export function renderSecurityCenterPage(
  summary: {
    totalRules: number;
    activeTemporaryBlocks: Array<{ id: string; cidr?: string; reason: string; expiresAt?: string }>;
    totalRateLimits: number;
    totalEvents: number;
    blockedRequests: number;
    rateLimitedRequests: number;
    topClientIps: Array<{ ip: string; count: number; blocked: number }>;
    wafStatus: { engine: string; status: "not_configured" | "enabled"; note: string };
  },
  rules: Array<{ id: string; priority: number; action: string; cidr?: string; host?: string; pathPrefix?: string; projectId?: string; reason: string; expiresAt?: string }>,
  rateLimits: Array<{ id: string; pathPrefix: string; limit: number; windowMs: number; projectId?: string; host?: string; worker?: string }>,
  events: Array<{ id: string; timestamp: string; ruleId: string; action: string; clientIp: string; method: string; path: string; host?: string; projectId?: string; reason: string }>,
  hostname?: string,
): string {
  const overviewHtml = `
  <div class="v8-stats-grid mb-5">
    <div class="v8-stat-card"><div class="v8-stat-label">IP Access Rules</div><div class="v8-stat-value">${summary.totalRules}</div></div>
    <div class="v8-stat-card"><div class="v8-stat-label">Active Temp Blocks</div><div class="v8-stat-value">${summary.activeTemporaryBlocks.length}</div></div>
    <div class="v8-stat-card"><div class="v8-stat-label">Blocked Requests</div><div class="v8-stat-value">${summary.blockedRequests}</div></div>
    <div class="v8-stat-card"><div class="v8-stat-label">Rate Limited (429)</div><div class="v8-stat-value">${summary.rateLimitedRequests}</div></div>
  </div>
  <section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("shield", 15)}WAF Engine Status</h2><span class="v8-badge ${summary.wafStatus.status === "enabled" ? "v8-badge-success" : "v8-badge-neutral"}">${escapeHtml(summary.wafStatus.status === "enabled" ? summary.wafStatus.engine : "Not Configured")}</span></div>
    <div class="v8-card-body"><p class="text-sm text-muted" style="margin:0;">${escapeHtml(summary.wafStatus.note)}</p></div>
  </section>
  <section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("plus", 15)}Add IP Access / Temporary Block Rule</h2><button type="button" onclick="rollbackRules()" class="v8-btn v8-btn-sm">Rollback Last Change</button></div>
    <div class="v8-card-body">
      <div class="v8-grid v8-grid-3" style="gap:10px;align-items:end;">
        <div><label class="v8-label">Action</label><select id="secAction" class="v8-select"><option value="deny">deny</option><option value="allow">allow</option><option value="log_only">log_only</option></select></div>
        <div><label class="v8-label">IP / CIDR (IPv4 or IPv6)</label><input id="secCidr" class="v8-input v8-mono" placeholder="203.0.113.10/32 or 2001:db8::/32"></div>
        <div><label class="v8-label">Priority (lower = first)</label><input id="secPriority" type="number" class="v8-input" value="100"></div>
        <div><label class="v8-label">Path Prefix (optional)</label><input id="secPath" class="v8-input v8-mono" placeholder="/run/ or /pages/"></div>
        <div><label class="v8-label">Host / Domain (optional)</label><input id="secHost" class="v8-input v8-mono" placeholder="app.example.com"></div>
        <div><label class="v8-label">TTL Seconds (optional temp block)</label><input id="secTtl" type="number" class="v8-input" placeholder="e.g. 300"></div>
        <div style="grid-column:span 2;"><label class="v8-label">Reason</label><input id="secReason" class="v8-input" placeholder="Abuse / manual operator block"></div>
        <div><button type="button" onclick="addSecRule()" class="v8-btn v8-btn-primary" style="width:100%;">Add Rule</button></div>
      </div>
    </div>
  </section>
  <section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("activity", 15)}Rate Limiting Rules (${rateLimits.length})</h2></div>
    <div class="v8-card-body">
      <div class="v8-grid v8-grid-4 mb-4" style="gap:10px;align-items:end;">
        <div><label class="v8-label">Path Prefix</label><input id="rlPath" class="v8-input v8-mono" value="/run/"></div>
        <div><label class="v8-label">Max Requests</label><input id="rlLimit" type="number" class="v8-input" value="60"></div>
        <div><label class="v8-label">Window (ms)</label><input id="rlWindow" type="number" class="v8-input" value="60000"></div>
        <div><button type="button" onclick="addRlRule()" class="v8-btn v8-btn-primary" style="width:100%;">Add Rate Limit</button></div>
      </div>
      <div class="v8-table-wrap"><table class="v8-table"><thead><tr><th>Path Prefix</th><th>Limit</th><th>Window</th><th>Scope</th><th>Actions</th></tr></thead><tbody>
        ${rateLimits.length ? rateLimits.map((r) => `<tr><td class="v8-mono">${escapeHtml(r.pathPrefix)}</td><td>${r.limit}</td><td>${r.windowMs}ms</td><td class="text-xs text-muted">${escapeHtml([r.projectId, r.host, r.worker].filter(Boolean).join(" / ") || "Global")}</td><td><button type="button" onclick="delRlRule('${escapeHtml(r.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join("") : `<tr><td colspan="5" class="text-center text-muted">No rate limit rules configured</td></tr>`}
      </tbody></table></div>
    </div>
  </section>
  <section class="v8-card mb-5">
    <div class="v8-card-header"><h2 class="v8-card-title">${icon("globe", 15)}Top Client IPs & Security Events (${events.length})</h2></div>
    <div class="v8-card-body">
      <div class="v8-grid v8-grid-4 mb-4" style="gap:8px;align-items:end;">
        <input id="evIp" class="v8-input v8-mono" placeholder="Filter IP">
        <input id="evHost" class="v8-input v8-mono" placeholder="Filter Domain">
        <select id="evAction" class="v8-select"><option value="">All Actions</option><option value="deny">deny</option><option value="rate_limited">rate_limited</option><option value="log_only">log_only</option></select>
        <button type="button" onclick="filterSecEvents()" class="v8-btn v8-btn-sm">Filter Events</button>
      </div>
      <div class="v8-table-wrap"><table class="v8-table"><thead><tr><th>Time</th><th>Action</th><th>Client IP</th><th>Method & Path</th><th>Host</th><th>Reason</th></tr></thead><tbody id="secEventsBody">
        ${events.length ? events.map((e) => `<tr><td class="text-xs text-muted v8-mono">${escapeHtml(e.timestamp.slice(0, 19).replace("T", " "))}</td><td><span class="v8-badge ${e.action === "deny" || e.action === "rate_limited" ? "v8-badge-error" : "v8-badge-info"}">${escapeHtml(e.action)}</span></td><td class="v8-mono">${escapeHtml(e.clientIp)}</td><td class="v8-mono text-xs">${escapeHtml(e.method)} ${escapeHtml(e.path)}</td><td class="text-xs">${escapeHtml(e.host || "-")}</td><td class="text-xs">${escapeHtml(e.reason)}</td></tr>`).join("") : `<tr><td colspan="6" class="text-center text-muted">No security events recorded</td></tr>`}
      </tbody></table></div>
    </div>
  </section>`;

  const scripts = `<script>
    async function addSecRule(){
      const ttl = Number(document.getElementById('secTtl').value || 0);
      const body = {
        action: document.getElementById('secAction').value,
        cidr: document.getElementById('secCidr').value.trim() || undefined,
        priority: Number(document.getElementById('secPriority').value || 100),
        pathPrefix: document.getElementById('secPath').value.trim() || undefined,
        host: document.getElementById('secHost').value.trim() || undefined,
        reason: document.getElementById('secReason').value.trim() || 'Operator rule',
        expiresAt: ttl > 0 ? new Date(Date.now() + ttl * 1000).toISOString() : undefined,
      };
      const r = await fetch('/admin/api/security/rules', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const d = await r.json();
      if (d.success) location.reload(); else alert(d.error || 'Failed to add rule');
    }
    async function delSecRule(id){ if(!confirm('Delete security rule?')) return; const r = await fetch('/admin/api/security/rules/' + encodeURIComponent(id), { method: 'DELETE' }); const d = await r.json(); if (d.success) location.reload(); else alert(d.error); }
    async function rollbackRules(){ if(!confirm('Rollback last rule change?')) return; const r = await fetch('/admin/api/security/rules/rollback', { method: 'POST' }); const d = await r.json(); if (d.success) location.reload(); else alert('No previous rule state to rollback'); }
    async function addRlRule(){
      const body = { pathPrefix: document.getElementById('rlPath').value.trim(), limit: Number(document.getElementById('rlLimit').value), windowMs: Number(document.getElementById('rlWindow').value) };
      const r = await fetch('/admin/api/security/rate-limits', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const d = await r.json(); if (d.success) location.reload(); else alert(d.error);
    }
    async function delRlRule(id){ if(!confirm('Delete rate limit?')) return; const r = await fetch('/admin/api/security/rate-limits/' + encodeURIComponent(id), { method: 'DELETE' }); const d = await r.json(); if (d.success) location.reload(); else alert(d.error); }
    async function filterSecEvents(){
      const q = new URLSearchParams();
      const ip = document.getElementById('evIp').value.trim(); if (ip) q.set('clientIp', ip);
      const host = document.getElementById('evHost').value.trim(); if (host) q.set('host', host);
      const action = document.getElementById('evAction').value; if (action) q.set('action', action);
      const r = await fetch('/admin/api/security/events?' + q.toString());
      const d = await r.json();
      if (!d.success) return;
      const body = document.getElementById('secEventsBody');
      body.innerHTML = (d.data.events || []).map(e => '<tr><td class="text-xs text-muted v8-mono">' + (e.timestamp||'').slice(0,19).replace('T',' ') + '</td><td><span class="v8-badge ' + (e.action==='deny'||e.action==='rate_limited'?'v8-badge-error':'v8-badge-info') + '">' + e.action + '</span></td><td class="v8-mono">' + e.clientIp + '</td><td class="v8-mono text-xs">' + e.method + ' ' + e.path + '</td><td class="text-xs">' + (e.host||'-') + '</td><td class="text-xs">' + e.reason + '</td></tr>').join('') || '<tr><td colspan="6" class="text-center text-muted">No matching events</td></tr>';
    }
  </script>`;

  return renderSimpleTablePage({
    title: "Security Center",
    desc: "Network Policy Engine: IPv4/IPv6 CIDR access rules, temporary blocks, per-route rate limiting, and security event logs.",
    activeNav: "security-center",
    section: "Security",
    extraTopHtml: overviewHtml,
    scripts,
    columns: ["Priority", "Action", "CIDR / Scope", "Expires", "Reason", "Actions"],
    rowsHtml: rules.map((r) => `<tr><td>${r.priority}</td><td><span class="v8-badge ${r.action === "deny" ? "v8-badge-error" : r.action === "allow" ? "v8-badge-success" : "v8-badge-info"}">${escapeHtml(r.action)}</span></td><td class="v8-mono text-xs">${escapeHtml([r.cidr, r.host, r.pathPrefix, r.projectId].filter(Boolean).join(" | ") || "Any")}</td><td class="text-xs text-muted">${escapeHtml(r.expiresAt ? r.expiresAt.slice(0, 19).replace("T", " ") : "Permanent")}</td><td class="text-xs">${escapeHtml(r.reason)}</td><td><button type="button" onclick="delSecRule('${escapeHtml(r.id)}')" class="v8-btn v8-btn-danger v8-btn-sm">Delete</button></td></tr>`).join(""),
    emptyTitle: "No IP access rules configured",
    hostname,
  });
}
