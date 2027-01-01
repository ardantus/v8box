import { V8BOX_FAVICON_DATA_URI, v8boxLogoSvg, icon } from "./icons.ts";
import { V8BOX_STYLES } from "./styles.ts";

export interface BreadcrumbItem {
  label: string;
  href?: string;
}

export interface ShellOptions {
  title: string;
  description?: string;
  activeNav: string;
  breadcrumbs: BreadcrumbItem[];
  content: string;
  scripts?: string;
  hostname?: string;
}

interface NavItem {
  id: string;
  label: string;
  icon: string;
  href?: string;
  planned?: boolean;
}

interface NavGroup {
  title: string;
  items: NavItem[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    title: "Overview",
    items: [
      { id: "dashboard", label: "Dashboard", icon: "layout-dashboard", href: "/admin" },
      { id: "projects", label: "Projects", icon: "folder", href: "/admin/projects" },
      { id: "catalog", label: "Service Catalog", icon: "grid", href: "/admin/catalog" },
    ],
  },
  {
    title: "Compute",
    items: [
      { id: "workers", label: "Workers", icon: "cpu", href: "/admin/workers" },
      { id: "pages", label: "Pages", icon: "globe", href: "/admin/pages" },
      { id: "cron", label: "Cron Triggers", icon: "clock", href: "/admin/cron" },
      { id: "workflows", label: "Workflows", icon: "layers", href: "/admin/workflows" },
      { id: "containers", label: "Containers", icon: "server", href: "/admin/containers" },
    ],
  },
  {
    title: "Storage & Databases",
    items: [
      { id: "database", label: "SQL Database", icon: "database", href: "/admin/database" },
      { id: "s3", label: "Object Storage", icon: "hard-drive", href: "/admin/s3" },
      { id: "kv", label: "KV Storage", icon: "layers", href: "/admin/kv" },
      { id: "durable-objects", label: "Durable Objects", icon: "server", href: "/admin/durable-objects" },
      { id: "queues", label: "Queues", icon: "activity", href: "/admin/queues" },
      { id: "vector", label: "Vector Database", icon: "database", href: "/admin/vector" },
    ],
  },
  {
    title: "Networking",
    items: [
      { id: "routes", label: "Routes & Domains", icon: "globe", href: "/admin/routes" },
      { id: "cloudflare", label: "Cloudflare Integration", icon: "cloud", href: "/admin/cloudflare" },
    ],
  },
  {
    title: "AI & Automation",
    items: [
      { id: "ai-gateway", label: "AI Gateway", icon: "sparkles", href: "/admin/ai-gateway" },
      { id: "workers-ai", label: "Workers AI", icon: "cpu", href: "/admin/workers-ai" },
      { id: "browser-auto", label: "Browser Automation", icon: "globe", href: "/admin/browser" },
    ],
  },
  {
    title: "Security",
    items: [
      { id: "security-center", label: "Security Center", icon: "shield", href: "/admin/security" },
      { id: "users", label: "Users & Access", icon: "user", href: "/admin/users" },
      { id: "api-tokens", label: "API Tokens", icon: "lock", href: "/admin/tokens" },
      { id: "secrets", label: "Secrets", icon: "shield", href: "/admin/secrets" },
      { id: "audit-logs", label: "Audit Logs", icon: "terminal", href: "/admin/audit" },
    ],
  },
  {
    title: "Observability",
    items: [
      { id: "observability", label: "Logs & Metrics", icon: "activity", href: "/admin/observability" },
    ],
  },
  {
    title: "Platform Management",
    items: [
      { id: "deployments", label: "Deployments", icon: "upload", href: "/admin/deployments" },
      { id: "backup", label: "Backup & Restore", icon: "hard-drive", href: "/admin/backups" },
      { id: "settings", label: "System Settings", icon: "settings", href: "/admin/settings" },
    ],
  },
];

export function escapeHtml(value: string): string {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export const THEME_INIT_SCRIPT = `
(function() {
  try {
    var saved = localStorage.getItem('v8box-theme');
    var prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    if (saved === 'dark' || (!saved && prefersDark)) {
      document.documentElement.classList.add('dark');
    }
  } catch (e) {}
})();
`;

export function renderAppShell(options: ShellOptions): string {
  const navHtml = NAV_GROUPS.map((group) => {
    const itemsHtml = group.items.map((item) => {
      const isActive = item.id === options.activeNav;
      if (item.planned || !item.href) {
        return `<div class="v8-nav-item disabled" data-nav-label="${escapeHtml(item.label.toLowerCase())}" aria-disabled="true" title="${escapeHtml(item.label)} (Planned)">
          <span class="v8-nav-item-left">${icon(item.icon, 15)}<span>${escapeHtml(item.label)}</span></span>
          <span class="v8-planned-pill">Planned</span>
        </div>`;
      }
      return `<a href="${item.href}" class="v8-nav-item ${isActive ? "active" : ""}" data-nav-label="${escapeHtml(item.label.toLowerCase())}">
        <span class="v8-nav-item-left">${icon(item.icon, 15)}<span>${escapeHtml(item.label)}</span></span>
      </a>`;
    }).join("");

    return `<div class="v8-nav-group" data-nav-group>
      <div class="v8-nav-group-title">${escapeHtml(group.title)}</div>
      ${itemsHtml}
    </div>`;
  }).join("");

  const breadcrumbsHtml = options.breadcrumbs.map((crumb, idx) => {
    const isLast = idx === options.breadcrumbs.length - 1;
    const sep = idx > 0 ? `<span class="text-muted">/</span>` : "";
    if (isLast || !crumb.href) {
      return `${sep}<span class="current">${escapeHtml(crumb.label)}</span>`;
    }
    return `${sep}<a href="${crumb.href}">${escapeHtml(crumb.label)}</a>`;
  }).join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(options.title)} — V8Box</title>
  <meta name="description" content="${escapeHtml(options.description || "V8Box — Your Cloud. Your Infrastructure.")}">
  <link rel="icon" type="image/svg+xml" href="${V8BOX_FAVICON_DATA_URI}">
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <script>${THEME_INIT_SCRIPT}</script>
  <style>${V8BOX_STYLES}</style>
</head>
<body>
  <div class="v8-backdrop" onclick="toggleMobileNav(false)"></div>
  <div class="v8-shell">
    <aside class="v8-sidebar" aria-label="Primary Navigation">
      <div class="v8-sidebar-header">
        <a href="/admin" class="v8-brand">
          ${v8boxLogoSvg(26)}
          <span>V8Box</span>
          <span class="v8-brand-tag">Local</span>
        </a>
        <button type="button" class="v8-btn v8-btn-ghost v8-btn-icon" onclick="toggleSidebar()" title="Collapse sidebar" aria-label="Collapse sidebar">
          ${icon("x", 16)}
        </button>
      </div>

      <div class="v8-nav-search">
        <div class="v8-nav-search-wrap">
          ${icon("search", 14)}
          <input type="search" id="v8NavFilter" class="v8-nav-search-input" placeholder="Filter navigation..." aria-label="Filter navigation" oninput="filterNav(this.value)">
        </div>
      </div>

      <nav class="v8-nav">
        ${navHtml}
      </nav>

      <div class="v8-sidebar-footer">
        <span class="v8-mono text-xs">V8Box Platform</span>
        <span class="v8-badge v8-badge-neutral">Deno V8</span>
      </div>
    </aside>

    <div class="v8-main">
      <header class="v8-header">
        <div class="v8-header-left">
          <button type="button" class="v8-btn v8-btn-ghost v8-btn-icon" onclick="toggleSidebar()" title="Toggle navigation" aria-label="Toggle navigation">
            ${icon("menu", 18)}
          </button>
          <div class="v8-breadcrumbs" aria-label="Breadcrumb">
            ${breadcrumbsHtml}
          </div>
        </div>

        <div class="v8-header-right">
          ${options.hostname ? `<span class="v8-badge v8-badge-neutral v8-mono" title="Infrastructure host">${escapeHtml(options.hostname)}</span>` : ""}
          <button type="button" class="v8-btn v8-btn-ghost v8-btn-icon" id="v8ThemeBtn" onclick="toggleTheme()" title="Toggle light/dark theme" aria-label="Toggle theme">
            <span class="theme-icon-sun">${icon("sun", 16)}</span>
            <span class="theme-icon-moon" style="display:none">${icon("moon", 16)}</span>
          </button>
          <span class="v8-badge v8-badge-info" title="Authenticated Administrator">
            ${icon("user", 13)}
            <span>Admin</span>
          </span>
          <a href="/admin/logout" class="v8-btn v8-btn-ghost v8-btn-sm" title="Sign out">
            ${icon("log-out", 15)}
            <span>Logout</span>
          </a>
        </div>
      </header>

      <main class="v8-content">
        ${options.content}
      </main>
    </div>
  </div>

  <div id="v8ToastContainer" class="v8-toast-container" aria-live="polite"></div>

  <script>
    function updateThemeIcons() {
      var isDark = document.documentElement.classList.contains('dark');
      var sun = document.querySelector('.theme-icon-sun');
      var moon = document.querySelector('.theme-icon-moon');
      if (sun && moon) {
        sun.style.display = isDark ? 'inline-flex' : 'none';
        moon.style.display = isDark ? 'none' : 'inline-flex';
      }
    }

    function toggleTheme() {
      var isDark = document.documentElement.classList.toggle('dark');
      try { localStorage.setItem('v8box-theme', isDark ? 'dark' : 'light'); } catch (e) {}
      updateThemeIcons();
    }

    function toggleMobileNav(open) {
      document.body.classList.toggle('mobile-nav-open', open);
    }

    function toggleSidebar() {
      if (window.innerWidth <= 768) {
        document.body.classList.toggle('mobile-nav-open');
      } else {
        document.body.classList.toggle('sidebar-collapsed');
      }
    }

    function filterNav(query) {
      var q = (query || '').trim().toLowerCase();
      document.querySelectorAll('[data-nav-group]').forEach(function(group) {
        var visibleCount = 0;
        group.querySelectorAll('[data-nav-label]').forEach(function(item) {
          var label = item.getAttribute('data-nav-label') || '';
          var match = !q || label.includes(q);
          item.style.display = match ? '' : 'none';
          if (match) visibleCount++;
        });
        group.style.display = visibleCount > 0 ? '' : 'none';
      });
    }

    function showToast(message, type) {
      var container = document.getElementById('v8ToastContainer');
      if (!container) return;
      var el = document.createElement('div');
      el.className = 'v8-toast';
      if (type === 'error') el.style.borderColor = 'rgba(220,38,38,0.6)';
      if (type === 'success') el.style.borderColor = 'rgba(22,163,74,0.6)';
      el.textContent = message;
      container.appendChild(el);
      setTimeout(function() { el.remove(); }, 3200);
    }

    function v8InitTables() {
      document.querySelectorAll('table.v8-table').forEach(function(table, idx) {
        if (table.dataset.v8Enhanced) return;
        var tbody = table.querySelector('tbody');
        if (!tbody) return;
        var allRows = Array.from(tbody.querySelectorAll('tr'));
        if (allRows.length === 0) return;
        table.dataset.v8Enhanced = '1';

        var badges = new Set();
        allRows.forEach(function(r) {
          r.querySelectorAll('.v8-badge').forEach(function(b) {
            var t = (b.textContent || '').trim();
            if (t && t.length <= 24) badges.add(t);
          });
        });

        var toolbar = document.createElement('div');
        toolbar.className = 'v8-table-toolbar';
        toolbar.style.cssText = 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;justify-content:space-between;padding:10px 14px;border-bottom:1px solid var(--border);background:var(--bg-subtle,transparent);';

        var left = document.createElement('div');
        left.style.cssText = 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;flex:1;';

        var search = document.createElement('input');
        search.type = 'search';
        search.className = 'v8-input v8-table-search';
        search.placeholder = 'Search table...';
        search.style.cssText = 'max-width:240px;padding:6px 10px;font-size:12px;';
        left.appendChild(search);

        var filter = document.createElement('select');
        filter.className = 'v8-select v8-table-filter';
        filter.style.cssText = 'max-width:160px;padding:6px 10px;font-size:12px;';
        var optAll = document.createElement('option');
        optAll.value = '';
        optAll.textContent = 'All Status/Type';
        filter.appendChild(optAll);
        Array.from(badges).sort().forEach(function(b) {
          var o = document.createElement('option');
          o.value = b.toLowerCase();
          o.textContent = b;
          filter.appendChild(o);
        });
        if (badges.size > 0) left.appendChild(filter);

        var right = document.createElement('div');
        right.style.cssText = 'display:flex;gap:8px;align-items:center;font-size:12px;';

        var sizeSel = document.createElement('select');
        sizeSel.className = 'v8-select v8-table-size';
        sizeSel.style.cssText = 'width:auto;padding:5px 8px;font-size:12px;';
        [10, 25, 50, 9999].forEach(function(n) {
          var o = document.createElement('option');
          o.value = String(n);
          o.textContent = n === 9999 ? 'All' : n + ' / page';
          sizeSel.appendChild(o);
        });
        right.appendChild(sizeSel);

        var info = document.createElement('span');
        info.className = 'text-xs text-muted';
        right.appendChild(info);

        var prevBtn = document.createElement('button');
        prevBtn.type = 'button';
        prevBtn.className = 'v8-btn v8-btn-sm';
        prevBtn.textContent = 'Prev';
        var nextBtn = document.createElement('button');
        nextBtn.type = 'button';
        nextBtn.className = 'v8-btn v8-btn-sm';
        nextBtn.textContent = 'Next';
        right.appendChild(prevBtn);
        right.appendChild(nextBtn);

        toolbar.appendChild(left);
        toolbar.appendChild(right);
        table.parentNode.insertBefore(toolbar, table);

        var page = 1;
        function render() {
          var q = search.value.trim().toLowerCase();
          var f = filter.value.trim().toLowerCase();
          var perPage = Number(sizeSel.value) || 10;
          var matched = allRows.filter(function(r) {
            var txt = (r.textContent || '').toLowerCase();
            if (q && !txt.includes(q)) return false;
            if (f && !txt.includes(f)) return false;
            return true;
          });
          var totalPages = Math.max(1, Math.ceil(matched.length / perPage));
          if (page > totalPages) page = totalPages;
          var start = (page - 1) * perPage;
          var end = start + perPage;
          allRows.forEach(function(r) { r.style.display = 'none'; });
          matched.slice(start, end).forEach(function(r) { r.style.display = ''; });
          info.textContent = matched.length + ' items · Page ' + page + '/' + totalPages;
          prevBtn.disabled = page <= 1;
          nextBtn.disabled = page >= totalPages;
        }

        search.addEventListener('input', function() { page = 1; render(); });
        filter.addEventListener('change', function() { page = 1; render(); });
        sizeSel.addEventListener('change', function() { page = 1; render(); });
        prevBtn.addEventListener('click', function() { if (page > 1) { page--; render(); } });
        nextBtn.addEventListener('click', function() { page++; render(); });
        render();
      });
    }

    updateThemeIcons();
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', v8InitTables);
    } else {
      v8InitTables();
    }
  </script>
  ${options.scripts || ""}
</body>
</html>`;
}
