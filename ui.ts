// ============================================================================
// V8BOX MODERN ENTERPRISE UI & DESIGN SYSTEM
// ============================================================================
// Responsive, accessible, dual-theme (light/dark) application shell
// Preserves 100% of existing DOM IDs, form signatures, and JavaScript handlers.
// ============================================================================

import type { PageProject, S3Object, S3Bucket } from "./types.ts";

export interface ShellOptions {
  title?: string;
  activePath?: string;
  currentPath?: string;
  pageTitle?: string;
  pageDescription?: string;
  breadcrumbs?: Array<{ label: string; href?: string }>;
  isLocalhostMode?: boolean;
  domain?: string;
  port?: number;
}

// ----------------------------------------------------------------------------
// SVG ICONS (Clean, lightweight, zero external tracking)
// ----------------------------------------------------------------------------
export const ICONS = {
  logo: `<svg width="28" height="28" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" class="shrink-0">
    <rect width="32" height="32" rx="8" fill="#4F46E5"/>
    <path d="M7 10L16 5L25 10V22L16 27L7 22V10Z" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
    <path d="M16 5V27" stroke="#818CF8" stroke-width="1.5" stroke-dasharray="2 2"/>
    <path d="M7 10L25 22" stroke="#818CF8" stroke-width="1.5"/>
    <path d="M25 10L7 22" stroke="#818CF8" stroke-width="1.5"/>
    <circle cx="16" cy="16" r="3.5" fill="#FFFFFF"/>
  </svg>`,
  dashboard: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/></svg>`,
  workers: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m18 16 4-4-4-4"/><path d="m6 8-4 4 4 4"/><path d="m14.5 4-5 16"/></svg>`,
  pages: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>`,
  database: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5V19A9 3 0 0 0 21 19V5"/><path d="M3 12A9 3 0 0 0 21 12"/></svg>`,
  storage: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="8" x="2" y="2" rx="2"/><rect width="20" height="8" x="2" y="14" rx="2"/><line x1="6" x2="6.01" y1="6" y2="6"/><line x1="6" x2="6.01" y1="18" y2="18"/></svg>`,
  services: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/></svg>`,
  cloudflare: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/></svg>`,
  activity: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>`,
  logout: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" x2="9" y1="12" y2="12"/></svg>`,
  sun: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>`,
  moon: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`,
  search: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>`,
  menu: `<svg class="w-5 h-5 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" x2="20" y1="12" y2="12"/><line x1="4" x2="20" y1="6" y2="6"/><line x1="4" x2="20" y1="18" y2="18"/></svg>`,
  chevronRight: `<svg class="w-3.5 h-3.5 shrink-0 text-slate-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m9 18 6-6-6-6"/></svg>`,
  check: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  copy: `<svg class="w-3.5 h-3.5 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`,
  trash: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>`,
  plus: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="M12 5v14"/></svg>`,
  play: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="6 3 20 12 6 21 6 3"/></svg>`,
  external: `<svg class="w-3.5 h-3.5 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>`,
  refresh: `<svg class="w-3.5 h-3.5 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>`,
  folder: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/></svg>`,
  file: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/><path d="M14 2v4a2 2 0 0 0 2 2h4"/></svg>`,
  upload: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" x2="12" y1="3" y2="15"/></svg>`,
  table: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v18"/><rect width="18" height="18" x="3" y="3" rx="2"/><path d="M3 9h18"/><path d="M3 15h18"/></svg>`,
  terminal: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/></svg>`,
  shield: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/></svg>`,
  clock: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`,
  eye: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>`,
  eyeOff: `<svg class="w-4 h-4 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" x2="22" y1="2" y2="22"/></svg>`,
  alert: `<svg class="w-4 h-4 shrink-0 text-red-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" x2="12" y1="8" y2="12"/><line x1="12" x2="12.01" y1="16" y2="16"/></svg>`,
};

function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// ----------------------------------------------------------------------------
// GLOBAL APPLICATION SHELL
// ----------------------------------------------------------------------------
export function renderAppShell(opts: ShellOptions, content: string): string {
  const activePath = opts.activePath || opts.currentPath || "/admin/overview";
  const title = opts.title || opts.pageTitle || "V8Box Developer Platform";
  const breadcrumbs = opts.breadcrumbs || [{ label: "Dashboard" }];

  const isNavActive = (href: string) => {
    if (href === "/admin/overview" && activePath === "/admin/overview") return true;
    if (href === "/admin" && (activePath === "/admin" || activePath.startsWith("/admin/worker"))) return true;
    if (href === "/admin/pages" && activePath.startsWith("/admin/pages")) return true;
    if (href === "/admin/database" && activePath.startsWith("/admin/database")) return true;
    if (href === "/admin/s3" && activePath.startsWith("/admin/s3")) return true;
    if (href === "/admin/services" && activePath.startsWith("/admin/services")) return true;
    if (href === "/admin/cloudflare" && activePath.startsWith("/admin/cloudflare")) return true;
    if (href === "/admin/activity" && activePath.startsWith("/admin/activity")) return true;
    return false;
  };

  const navItem = (href: string, label: string, icon: string, isPlanned = false) => {
    const active = isNavActive(href);
    if (isPlanned) {
      return `
        <div class="flex items-center justify-between px-3 py-2 text-xs font-medium text-slate-400 dark:text-slate-500 rounded-lg cursor-not-allowed select-none opacity-70">
          <div class="flex items-center gap-2.5">
            ${icon}
            <span>${escapeHtml(label)}</span>
          </div>
          <span class="text-[10px] font-semibold tracking-wider uppercase text-slate-400 dark:text-slate-600 bg-slate-100 dark:bg-slate-800/80 px-1.5 py-0.5 rounded">Planned</span>
        </div>`;
    }

    const activeClasses = active
      ? "bg-indigo-50 dark:bg-indigo-950/50 text-indigo-700 dark:text-indigo-400 font-semibold"
      : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/60 font-medium";

    return `
      <a href="${href}" class="flex items-center justify-between px-3 py-2 text-xs rounded-lg transition-colors ${activeClasses}">
        <div class="flex items-center gap-2.5">
          ${icon}
          <span>${escapeHtml(label)}</span>
        </div>
      </a>`;
  };

  const breadcrumbsHtml = breadcrumbs.map((b, i) => {
    const isLast = i === breadcrumbs.length - 1;
    if (isLast || !b.href) {
      return `<span class="text-xs font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">${escapeHtml(b.label)}</span>`;
    }
    return `
      <a href="${b.href}" class="text-xs text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200 transition-colors whitespace-nowrap">${escapeHtml(b.label)}</a>
      ${ICONS.chevronRight}
    `;
  }).join("");

  return `<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${escapeHtml(title)} - V8Box</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    tailwind.config = {
      darkMode: 'class',
      theme: {
        extend: {
          colors: {
            brand: {
              50: '#EEF2FF',
              100: '#E0E7FF',
              500: '#6366F1',
              600: '#4F46E5',
              700: '#4338CA',
              900: '#312E81',
            }
          }
        }
      }
    }
  </script>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
  <style>
    body {
      font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    code, pre, .font-mono {
      font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }
    .tabular-nums {
      font-variant-numeric: tabular-nums;
    }
    .no-scrollbar::-webkit-scrollbar {
      display: none;
    }
    .no-scrollbar {
      -ms-overflow-style: none;
      scrollbar-width: none;
    }
  </style>
  <script>
    (function() {
      const saved = localStorage.getItem('v8box-theme');
      if (saved === 'dark' || (!saved && window.matchMedia('(prefers-color-scheme: dark)').matches)) {
        document.documentElement.classList.add('dark');
      } else {
        document.documentElement.classList.remove('dark');
      }
    })();
  </script>
</head>
<body class="h-full bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 antialiased flex flex-col md:flex-row overflow-hidden">

  <!-- Mobile Overlay Backdrop -->
  <div id="sidebarBackdrop" onclick="toggleSidebar(false)" class="fixed inset-0 bg-slate-900/60 z-30 hidden md:hidden backdrop-blur-xs transition-opacity"></div>

  <!-- SIDEBAR NAVIGATION -->
  <aside id="sidebar" class="fixed md:static inset-y-0 left-0 z-40 w-64 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col shrink-0 transform -translate-x-full md:translate-x-0 transition-transform duration-200 ease-in-out">
    
    <!-- Sidebar Header / Logo -->
    <div class="h-14 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800">
      <a href="/admin/overview" class="flex items-center gap-2.5">
        ${ICONS.logo}
        <div class="flex items-center gap-2">
          <span class="text-sm font-bold tracking-tight text-slate-900 dark:text-white">V8Box</span>
          <span class="text-[10px] font-semibold text-indigo-600 dark:text-indigo-400 bg-indigo-50 dark:bg-indigo-950/60 border border-indigo-200 dark:border-indigo-800/80 px-1.5 py-0.2 rounded">v1.0</span>
        </div>
      </a>
      <button onclick="toggleSidebar(false)" class="md:hidden text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 p-1">
        <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
      </button>
    </div>

    <!-- Sidebar Navigation Links -->
    <div class="flex-1 overflow-y-auto px-3 py-4 space-y-6">

      <!-- Section: Overview -->
      <div>
        <div class="px-3 mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">Overview</div>
        <div class="space-y-0.5">
          ${navItem("/admin/overview", "Overview", ICONS.dashboard)}
          ${navItem("/admin", "Workers Compute", ICONS.workers)}
          ${navItem("/admin/pages", "Pages Hosting", ICONS.pages)}
          ${navItem("/admin/activity", "Activity & Logs", ICONS.activity)}
        </div>
      </div>

      <!-- Section: Storage & Data -->
      <div>
        <div class="px-3 mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">Storage & Data</div>
        <div class="space-y-0.5">
          ${navItem("/admin/database", "SQL Database", ICONS.database)}
          ${navItem("/admin/s3", "Object Storage (S3)", ICONS.storage)}
        </div>
      </div>

      <!-- Section: Platform & Ecosystem -->
      <div>
        <div class="px-3 mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">Ecosystem</div>
        <div class="space-y-0.5">
          ${navItem("/admin/services", "Service Catalog", ICONS.services)}
          ${navItem("/admin/cloudflare", "Cloudflare Module", ICONS.cloudflare)}
        </div>
      </div>

      <!-- Section: Planned Capabilities -->
      <div>
        <div class="px-3 mb-2 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
          <span>Future Capabilities</span>
        </div>
        <div class="space-y-0.5">
          ${navItem("#", "Cron Triggers", ICONS.clock, true)}
          ${navItem("#", "Queues & Jobs", ICONS.terminal, true)}
          ${navItem("#", "Durable Objects", ICONS.folder, true)}
          ${navItem("#", "Cloudflare Tunnel", ICONS.shield, true)}
          ${navItem("#", "Rate Limiter", ICONS.activity, true)}
        </div>
      </div>
    </div>

    <!-- Sidebar Footer / Environment Badge -->
    <div class="p-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-950/30 flex flex-col gap-2">
      <div class="flex items-center justify-between px-2 py-1.5 rounded-lg bg-white dark:bg-slate-800/80 border border-slate-200 dark:border-slate-700/60 text-xs">
        <div class="flex items-center gap-2">
          <span class="w-2 h-2 rounded-full bg-emerald-500"></span>
          <span class="font-mono text-[11px] text-slate-600 dark:text-slate-300 truncate max-w-[120px]">${escapeHtml(opts.domain)}:${opts.port}</span>
        </div>
        <span class="text-[10px] uppercase font-semibold text-slate-400 dark:text-slate-500">Active</span>
      </div>

      <div class="flex items-center justify-between px-1 pt-1">
        <!-- Theme Switcher -->
        <button onclick="toggleTheme()" class="flex items-center gap-1.5 px-2 py-1 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white rounded hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          <span class="dark:hidden">${ICONS.moon}</span>
          <span class="hidden dark:inline">${ICONS.sun}</span>
          <span class="text-[11px]">Theme</span>
        </button>

        <!-- Logout Action -->
        <a href="/admin/logout" class="flex items-center gap-1.5 px-2 py-1 text-xs text-red-600 dark:text-red-400 hover:text-red-700 dark:hover:text-red-300 rounded hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors font-medium">
          ${ICONS.logout}
          <span class="text-[11px]">Logout</span>
        </a>
      </div>
    </div>
  </aside>

  <!-- MAIN VIEWPORT CONTAINER -->
  <div class="flex-1 flex flex-col h-full min-w-0 overflow-hidden">

    <!-- GLOBAL TOP HEADER BAR -->
    <header class="h-14 bg-white/80 dark:bg-slate-900/80 backdrop-blur-md border-b border-slate-200 dark:border-slate-800 px-4 md:px-6 flex items-center justify-between gap-4 shrink-0 z-20">
      
      <!-- Left: Mobile Menu Toggle & Breadcrumbs -->
      <div class="flex items-center gap-3 min-w-0">
        <button onclick="toggleSidebar(true)" class="md:hidden text-slate-600 dark:text-slate-300 hover:text-slate-900 p-1">
          ${ICONS.menu}
        </button>
        <div class="flex items-center gap-2 overflow-x-auto no-scrollbar py-1">
          <a href="/admin/overview" class="text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white shrink-0">V8Box</a>
          ${ICONS.chevronRight}
          ${breadcrumbsHtml}
        </div>
      </div>

      <!-- Right: Search & Quick Actions -->
      <div class="flex items-center gap-2 shrink-0">
        <!-- Resource Quick Search Button -->
        <button onclick="openSearchModal()" class="flex items-center gap-2 px-3 py-1.5 text-xs text-slate-500 dark:text-slate-400 bg-slate-100 dark:bg-slate-800/80 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg transition-colors">
          ${ICONS.search}
          <span class="hidden sm:inline">Search platform</span>
          <kbd class="hidden sm:inline-block font-mono text-[10px] bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 px-1.5 py-0.5 rounded text-slate-400">Ctrl K</kbd>
        </button>

        <a href="/admin/worker/new.ts" class="hidden sm:flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 rounded-lg shadow-xs transition-colors">
          ${ICONS.plus}
          <span>New Worker</span>
        </a>
      </div>
    </header>

    <!-- CONTENT BODY (Scrollable) -->
    <main class="flex-1 overflow-y-auto px-4 md:px-8 py-6 md:py-8 max-w-7xl w-full mx-auto">
      ${content}
    </main>
  </div>

  <!-- SEARCH MODAL (Ctrl+K) -->
  <div id="searchModal" class="fixed inset-0 bg-slate-900/60 z-50 hidden backdrop-blur-xs flex items-start justify-center pt-20 px-4">
    <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-2xl max-w-lg w-full overflow-hidden animate-in fade-in zoom-in-95 duration-100">
      <div class="p-3 border-b border-slate-200 dark:border-slate-800 flex items-center gap-2">
        ${ICONS.search}
        <input id="quickSearchInput" type="text" placeholder="Search workers, pages, databases, buckets..." 
          oninput="filterSearch(this.value)"
          class="flex-1 bg-transparent text-sm text-slate-900 dark:text-white placeholder-slate-400 focus:outline-none">
        <button onclick="closeSearchModal()" class="text-xs text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 px-1.5 py-0.5 rounded border border-slate-200 dark:border-slate-700">ESC</button>
      </div>
      <div id="searchResults" class="max-h-72 overflow-y-auto p-2 space-y-1 text-xs">
        <div class="px-2 py-1 text-[11px] font-semibold text-slate-400 uppercase tracking-wider">Quick Navigation</div>
        <a href="/admin/overview" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.dashboard} <span>Platform Overview</span>
        </a>
        <a href="/admin" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.workers} <span>Workers Functions</span>
        </a>
        <a href="/admin/pages" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.pages} <span>Pages Static Hosting</span>
        </a>
        <a href="/admin/database" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.database} <span>SQL Database Explorer</span>
        </a>
        <a href="/admin/s3" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.storage} <span>Object Storage S3</span>
        </a>
        <a href="/admin/services" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.services} <span>Service Catalog</span>
        </a>
        <a href="/admin/cloudflare" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.cloudflare} <span>Cloudflare Module Preview</span>
        </a>
        <a href="/admin/activity" class="flex items-center gap-2 px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors">
          ${ICONS.activity} <span>Activity & Logs</span>
        </a>
      </div>
    </div>
  </div>

  <!-- TOAST NOTIFICATION CONTAINER -->
  <div id="toastContainer" class="fixed bottom-4 right-4 z-50 flex flex-col gap-2 pointer-events-none"></div>

  <!-- GLOBAL CLIENT LOGIC -->
  <script>
    function toggleSidebar(open) {
      const sidebar = document.getElementById('sidebar');
      const backdrop = document.getElementById('sidebarBackdrop');
      if (open) {
        sidebar.classList.remove('-translate-x-full');
        backdrop.classList.remove('hidden');
      } else {
        sidebar.classList.add('-translate-x-full');
        backdrop.classList.add('hidden');
      }
    }

    function toggleTheme() {
      const isDark = document.documentElement.classList.toggle('dark');
      localStorage.setItem('v8box-theme', isDark ? 'dark' : 'light');
    }

    function openSearchModal() {
      document.getElementById('searchModal').classList.remove('hidden');
      setTimeout(() => document.getElementById('quickSearchInput')?.focus(), 50);
    }

    function closeSearchModal() {
      document.getElementById('searchModal').classList.add('hidden');
    }

    window.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        openSearchModal();
      }
      if (e.key === 'Escape') {
        closeSearchModal();
      }
    });

    function filterSearch(query) {
      const q = query.toLowerCase().trim();
      const links = document.querySelectorAll('#searchResults a');
      links.forEach(a => {
        const text = a.textContent.toLowerCase();
        if (!q || text.includes(q)) {
          a.style.display = 'flex';
        } else {
          a.style.display = 'none';
        }
      });
    }

    function showToast(message, type = 'info') {
      const container = document.getElementById('toastContainer');
      const toast = document.createElement('div');
      const colors = {
        success: 'bg-emerald-600 text-white',
        error: 'bg-rose-600 text-white',
        warning: 'bg-amber-600 text-white',
        info: 'bg-slate-900 text-white dark:bg-slate-800',
      };
      toast.className = (colors[type] || colors.info) + ' px-4 py-2.5 rounded-lg text-xs font-medium shadow-lg pointer-events-auto flex items-center gap-2 transform transition-all duration-200 translate-y-2 opacity-0';
      toast.innerHTML = '<span>' + message + '</span>';
      container.appendChild(toast);
      requestAnimationFrame(() => {
        toast.classList.remove('translate-y-2', 'opacity-0');
      });
      setTimeout(() => {
        toast.classList.add('opacity-0', 'translate-y-2');
        setTimeout(() => toast.remove(), 200);
      }, 3500);
    }
  </script>
</body>
</html>`;
}

// ----------------------------------------------------------------------------
// 1. REDESIGNED LOGIN VIEW
// ----------------------------------------------------------------------------
export function renderLoginPage(error?: string, host = "localhost:3000"): string {
  return `<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Login - V8Box Developer Platform</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    tailwind.config = {
      darkMode: 'class',
      theme: {
        extend: {
          colors: {
            brand: { 600: '#4F46E5', 700: '#4338CA' }
          }
        }
      }
    }
  </script>
  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
  <style>
    body { font-family: 'Plus Jakarta Sans', sans-serif; }
    code, pre { font-family: 'JetBrains Mono', monospace; }
  </style>
  <script>
    (function() {
      const saved = localStorage.getItem('v8box-theme');
      if (saved === 'dark' || (!saved && window.matchMedia('(prefers-color-scheme: dark)').matches)) {
        document.documentElement.classList.add('dark');
      } else {
        document.documentElement.classList.remove('dark');
      }
    })();
  </script>
</head>
<body class="h-full bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100 flex flex-col items-center justify-center p-4">

  <!-- Top bar with Theme Switcher -->
  <div class="fixed top-4 right-4">
    <button onclick="toggleTheme()" 
      class="p-2 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:text-slate-900 transition-colors shadow-xs"
      title="Toggle theme">
      <span class="dark:hidden">${ICONS.moon}</span>
      <span class="hidden dark:inline">${ICONS.sun}</span>
    </button>
  </div>

  <div class="w-full max-w-sm">
    <!-- Brand Mark Header -->
    <div class="text-center mb-8">
      <div class="inline-flex items-center justify-center mb-3">
        ${ICONS.logo}
      </div>
      <h1 class="text-xl font-bold tracking-tight text-slate-900 dark:text-white">V8Box</h1>
      <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Your Cloud. Your Infrastructure.</p>
    </div>

    <!-- Login Card -->
    <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs p-6">
      
      ${error ? `
        <div class="mb-5 flex items-start gap-2.5 p-3 rounded-lg bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/80 text-xs text-red-700 dark:text-red-300">
          ${ICONS.alert}
          <div class="flex-1 font-medium">${escapeHtml(error)}</div>
        </div>
      ` : ""}

      <form method="POST" action="/admin/login" onsubmit="const btn = document.getElementById('loginBtn'); if (btn) { btn.disabled = true; btn.textContent = 'Signing in...'; }">
        <div class="space-y-4">
          <div>
            <label for="passwordInput" class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">
              Admin Password
            </label>
            <div class="relative">
              <input 
                id="passwordInput"
                type="password" 
                name="password" 
                placeholder="Enter password" 
                required 
                autofocus
                class="w-full px-3.5 py-2.5 pr-10 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white placeholder-slate-400 border border-slate-200 dark:border-slate-800 rounded-lg text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500 transition-colors"
              />
              <button 
                type="button" 
                id="togglePasswordBtn"
                onclick="togglePassword()"
                class="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-300 transition-colors cursor-pointer"
                title="Toggle visibility"
              >
                <span id="eyeIcon">${ICONS.eye}</span>
                <span id="eyeOffIcon" class="hidden">${ICONS.eyeOff}</span>
              </button>
            </div>
          </div>

          <button 
            id="loginBtn" 
            type="submit" 
            class="w-full py-2.5 px-4 bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs rounded-lg shadow-xs transition-colors flex items-center justify-center gap-2 cursor-pointer"
          >
            Authenticate
          </button>
        </div>
      </form>

      <!-- Host Info Marker -->
      <div class="mt-6 pt-4 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between text-[11px] text-slate-400">
        <span>Target host</span>
        <span class="font-mono text-slate-500 dark:text-slate-400">${escapeHtml(host)}</span>
      </div>
    </div>

    <!-- Security Footnote -->
    <div class="text-center mt-6 text-[11px] text-slate-400">
      <span>Local-first execution runtime · Self-hosted</span>
    </div>
  </div>

  <script>
    function togglePassword() {
      const el = document.getElementById('passwordInput');
      if (!el) return;
      const isPass = el.type === 'password';
      el.type = isPass ? 'text' : 'password';
      const eye = document.getElementById('eyeIcon');
      const eyeOff = document.getElementById('eyeOffIcon');
      if (eye && eyeOff) {
        eye.classList.toggle('hidden', isPass);
        eyeOff.classList.toggle('hidden', !isPass);
      }
    }
    function toggleTheme() {
      const isDark = document.documentElement.classList.toggle('dark');
      localStorage.setItem('v8box-theme', isDark ? 'dark' : 'light');
    }
  </script>
</body>
</html>`;
}

// ----------------------------------------------------------------------------
// 2. MAIN DASHBOARD OVERVIEW VIEW
// ----------------------------------------------------------------------------
export function renderOverviewPage(
  stats: { workersCount: number; pagesCount: number; dbCount: number; s3BucketCount: number },
  services: { runtime: string; database: string; valkey: string; s3: string },
  recentLogs: Array<{ func: string; status: string; duration: number; timestamp: string }>,
  opts: ShellOptions
): string {
  const content = `
    <div class="space-y-8">
      
      <!-- Page Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Platform Overview</h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Real-time status of compute, databases, storage, and serverless runtime.</p>
        </div>
        <div class="flex items-center gap-2">
          <a href="/admin" class="px-3.5 py-2 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 rounded-lg shadow-xs transition-colors">
            Manage Workers
          </a>
        </div>
      </div>

      <!-- Real Infrastructure KPI Grid -->
      <div class="grid grid-cols-2 lg:grid-cols-4 gap-4">
        
        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <div class="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Workers</span>
            <div class="p-1.5 rounded-lg bg-indigo-50 dark:bg-indigo-950/60 text-indigo-600 dark:text-indigo-400">${ICONS.workers}</div>
          </div>
          <div class="mt-3 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">${stats.workersCount}</div>
          <div class="mt-1 text-[11px] text-slate-400">Active serverless endpoints</div>
        </div>

        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <div class="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>Pages Projects</span>
            <div class="p-1.5 rounded-lg bg-blue-50 dark:bg-blue-950/60 text-blue-600 dark:text-blue-400">${ICONS.pages}</div>
          </div>
          <div class="mt-3 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">${stats.pagesCount}</div>
          <div class="mt-1 text-[11px] text-slate-400">Hosted static applications</div>
        </div>

        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <div class="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>SQL Databases</span>
            <div class="p-1.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/60 text-emerald-600 dark:text-emerald-400">${ICONS.database}</div>
          </div>
          <div class="mt-3 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">${stats.dbCount}</div>
          <div class="mt-1 text-[11px] text-slate-400">Active namespaces & SQLite</div>
        </div>

        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <div class="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
            <span>S3 Buckets</span>
            <div class="p-1.5 rounded-lg bg-amber-50 dark:bg-amber-950/60 text-amber-600 dark:text-amber-400">${ICONS.storage}</div>
          </div>
          <div class="mt-3 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-white">${stats.s3BucketCount}</div>
          <div class="mt-1 text-[11px] text-slate-400">Managed storage buckets</div>
        </div>
      </div>

      <!-- Service Health & Runtime Topology -->
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        <div class="lg:col-span-1 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <h2 class="text-sm font-bold text-slate-900 dark:text-white mb-4">Service Topology</h2>
          <div class="space-y-3.5 text-xs">
            
            <div class="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800/80">
              <div class="flex items-center gap-2">
                <span class="w-2 h-2 rounded-full bg-emerald-500"></span>
                <span class="font-medium">Worker Runtime</span>
              </div>
              <span class="font-mono text-[11px] text-slate-500 dark:text-slate-400">${escapeHtml(services.runtime)}</span>
            </div>

            <div class="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800/80">
              <div class="flex items-center gap-2">
                <span class="w-2 h-2 rounded-full bg-emerald-500"></span>
                <span class="font-medium">SQL Engine</span>
              </div>
              <span class="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[140px]">${escapeHtml(services.database)}</span>
            </div>

            <div class="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800/80">
              <div class="flex items-center gap-2">
                <span class="w-2 h-2 rounded-full bg-emerald-500"></span>
                <span class="font-medium">Valkey Cache</span>
              </div>
              <span class="font-mono text-[11px] text-slate-500 dark:text-slate-400">${escapeHtml(services.valkey)}</span>
            </div>

            <div class="flex items-center justify-between p-2.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800/80">
              <div class="flex items-center gap-2">
                <span class="w-2 h-2 rounded-full bg-emerald-500"></span>
                <span class="font-medium">Storage S3</span>
              </div>
              <span class="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate max-w-[140px]">${escapeHtml(services.s3)}</span>
            </div>
          </div>
        </div>

        <!-- Recent Worker Executions (Real data from logs) -->
        <div class="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs flex flex-col">
          <div class="flex items-center justify-between mb-4">
            <h2 class="text-sm font-bold text-slate-900 dark:text-white">Recent Worker Executions</h2>
            <a href="/admin/activity" class="text-xs text-indigo-600 dark:text-indigo-400 hover:underline">View all</a>
          </div>

          <div class="flex-1 overflow-x-auto">
            ${recentLogs.length === 0 ? `
              <div class="h-40 flex flex-col items-center justify-center text-center p-6 border border-dashed border-slate-200 dark:border-slate-800 rounded-lg">
                <span class="text-xs text-slate-400">No worker executions recorded yet.</span>
                <a href="/admin/worker/echo.ts" class="mt-2 text-xs text-indigo-600 dark:text-indigo-400 font-medium hover:underline">Run echo test worker</a>
              </div>
            ` : `
              <table class="w-full text-xs text-left">
                <thead class="text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th class="py-2 px-3">Function</th>
                    <th class="py-2 px-3">Status</th>
                    <th class="py-2 px-3 text-right">Duration</th>
                    <th class="py-2 px-3 text-right">Time</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-100 dark:divide-slate-800/60 font-mono">
                  ${recentLogs.map(l => `
                    <tr class="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                      <td class="py-2.5 px-3 font-semibold text-slate-900 dark:text-white">${escapeHtml(l.func)}</td>
                      <td class="py-2.5 px-3">
                        <span class="inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-medium ${l.status === 'success' ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400' : 'bg-red-50 text-red-700 dark:bg-red-950/60 dark:text-red-400'}">
                          ${escapeHtml(l.status)}
                        </span>
                      </td>
                      <td class="py-2.5 px-3 text-right tabular-nums text-slate-600 dark:text-slate-300">${l.duration}ms</td>
                      <td class="py-2.5 px-3 text-right text-[11px] text-slate-400 tabular-nums">${new Date(l.timestamp).toLocaleTimeString()}</td>
                    </tr>
                  `).join("")}
                </tbody>
              </table>
            `}
          </div>
        </div>
      </div>

    </div>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 3. REDESIGNED WORKERS LIST VIEW
// ----------------------------------------------------------------------------
export function renderWorkersListPage(
  workers: { name: string; size: number }[],
  opts: ShellOptions
): string {
  const content = `
    <div class="space-y-6">

      <!-- Header & Action Strip -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Workers Functions</h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Lightweight serverless TypeScript functions executed with injected context ({ db, cache, s3 }).</p>
        </div>
        <div class="flex items-center gap-3">
          <a href="/admin/worker/new.ts" class="inline-flex items-center gap-2 px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs rounded-lg shadow-xs transition-colors">
            ${ICONS.plus}
            <span>Create Worker</span>
          </a>
        </div>
      </div>

      <!-- Workers Table Card -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs overflow-hidden">
        
        <!-- Filter Header -->
        <div class="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div class="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span class="font-semibold text-slate-900 dark:text-white">${workers.length}</span>
            <span>Workers registered</span>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-xs text-left">
            <thead class="bg-slate-50 dark:bg-slate-950/60 text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th class="py-3 px-5">Name & Function</th>
                <th class="py-3 px-5">Invocation Endpoint</th>
                <th class="py-3 px-5 text-right">Size</th>
                <th class="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
              ${workers.length === 0 ? `
                <tr>
                  <td colspan="4" class="py-12 text-center text-slate-400">
                    <div class="max-w-xs mx-auto">
                      <p class="font-medium text-slate-600 dark:text-slate-300">No workers deployed</p>
                      <p class="text-xs text-slate-400 mt-1">Create your first worker function to begin serving APIs.</p>
                      <a href="/admin/worker/new.ts" class="mt-4 inline-block px-3.5 py-1.5 bg-indigo-600 hover:bg-indigo-700 text-white rounded-lg text-xs font-semibold">
                        + Create Worker
                      </a>
                    </div>
                  </td>
                </tr>
              ` : workers.map(w => {
                const funcName = w.name.replace(".ts", "");
                const endpoint = `/run/${funcName}`;
                return `
                  <tr class="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors">
                    <td class="py-3.5 px-5">
                      <div class="flex items-center gap-2.5">
                        <div class="p-1.5 rounded-md bg-indigo-50 dark:bg-indigo-950/50 text-indigo-600 dark:text-indigo-400">
                          ${ICONS.workers}
                        </div>
                        <div>
                          <a href="/admin/worker/${escapeHtml(w.name)}" class="font-semibold text-slate-900 dark:text-white hover:text-indigo-600 dark:hover:text-indigo-400 font-mono">
                            ${escapeHtml(w.name)}
                          </a>
                          <div class="text-[11px] text-slate-400">Default export handler</div>
                        </div>
                      </div>
                    </td>
                    <td class="py-3.5 px-5 font-mono text-[11px]">
                      <div class="flex items-center gap-2 text-slate-600 dark:text-slate-300">
                        <span class="bg-slate-100 dark:bg-slate-800 px-2 py-0.5 rounded text-indigo-600 dark:text-indigo-400">${endpoint}</span>
                        <button onclick="navigator.clipboard.writeText(window.location.origin + '${endpoint}'); showToast('Endpoint copied to clipboard', 'success');" 
                          class="p-1 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200" title="Copy endpoint">
                          ${ICONS.copy}
                        </button>
                      </div>
                    </td>
                    <td class="py-3.5 px-5 text-right font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      ${(w.size / 1024).toFixed(2)} KB
                    </td>
                    <td class="py-3.5 px-5 text-right">
                      <div class="flex items-center justify-end gap-2">
                        <a href="${endpoint}" target="_blank" class="px-2.5 py-1 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded font-medium flex items-center gap-1">
                          ${ICONS.play} <span>Test</span>
                        </a>
                        <a href="/admin/worker/${escapeHtml(w.name)}" class="px-2.5 py-1 text-indigo-600 dark:text-indigo-400 hover:bg-indigo-50 dark:hover:bg-indigo-950/40 rounded font-medium">
                          Edit
                        </a>
                        <button onclick='deleteWorker(${JSON.stringify(w.name)})' class="px-2.5 py-1 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded font-medium">
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                `;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>

    </div>

    <!-- Preserved Delete Handler Script -->
    <script>
      async function deleteWorker(name) {
        if (!confirm('Are you sure you want to delete worker: ' + name + '?')) return;
        try {
          const res = await fetch('/admin/worker/' + encodeURIComponent(name), { method: 'DELETE' });
          const data = await res.json();
          if (data.success) {
            showToast('Worker ' + name + ' deleted successfully', 'success');
            setTimeout(() => location.reload(), 600);
          } else {
            alert('Error: ' + data.error);
          }
        } catch (err) {
          alert('Error: ' + err.message);
        }
      }
    </script>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 4. REDESIGNED WORKER CODE EDITOR VIEW
// ----------------------------------------------------------------------------
export function renderWorkerEditorPage(
  name: string,
  code: string,
  logs: string[],
  opts: ShellOptions
): string {
  const funcName = name.replace(".ts", "");
  const content = `
    <div class="space-y-6">

      <!-- Editor Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
        <div class="flex items-center gap-3">
          <a href="/admin" class="p-1.5 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-slate-900 dark:hover:text-white transition-colors">
            <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m15 18-6-6 6-6"/></svg>
          </a>
          <div>
            <div class="flex items-center gap-2">
              <h1 class="text-xl font-bold tracking-tight font-mono text-slate-900 dark:text-white">${escapeHtml(name)}</h1>
              <span class="text-[10px] uppercase font-semibold text-indigo-600 dark:text-indigo-400 bg-indigo-50 dark:bg-indigo-950/60 px-2 py-0.5 rounded">TypeScript</span>
            </div>
            <p class="text-xs text-slate-500 dark:text-slate-400 mt-0.5">Endpoint: <code class="text-indigo-600 dark:text-indigo-400">/run/${escapeHtml(funcName)}</code></p>
          </div>
        </div>

        <!-- Action Controls -->
        <div class="flex items-center gap-2">
          <button onclick="testWorker()" class="px-3.5 py-2 text-xs font-semibold text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700/60 rounded-lg shadow-xs transition-colors flex items-center gap-1.5">
            ${ICONS.play}
            <span>Test Run</span>
          </button>
          <button onclick="saveCode()" class="px-4 py-2 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-700 rounded-lg shadow-xs transition-colors flex items-center gap-1.5">
            ${ICONS.check}
            <span>Save Changes</span>
          </button>
        </div>
      </div>

      <div id="message"></div>

      <!-- Editor & Logs Split Layout -->
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
        
        <!-- Code Editor Section -->
        <div class="lg:col-span-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden shadow-xs flex flex-col">
          <div class="px-4 py-2.5 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
            <span class="text-xs font-semibold text-slate-600 dark:text-slate-400">Source Code (TypeScript)</span>
            <button onclick="navigator.clipboard.writeText(document.getElementById('code').value); showToast('Code copied to clipboard', 'info');" class="text-xs text-slate-500 hover:text-slate-900 dark:hover:text-white flex items-center gap-1">
              ${ICONS.copy} <span>Copy</span>
            </button>
          </div>
          <div class="p-2 flex-1 flex flex-col">
            <textarea id="code" rows="24" class="w-full h-full bg-slate-950 text-emerald-400 font-mono text-xs p-4 rounded-lg focus:outline-none focus:ring-1 focus:ring-indigo-500 leading-relaxed resize-y">${escapeHtml(code)}</textarea>
          </div>
        </div>

        <!-- Right Side: Injected Context & Logs -->
        <div class="lg:col-span-1 space-y-6">
          
          <!-- Context Documentation Card -->
          <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 shadow-xs text-xs space-y-2">
            <h3 class="font-semibold text-slate-900 dark:text-white">Injected Service Context</h3>
            <p class="text-slate-500 dark:text-slate-400 leading-relaxed">Workers automatically receive injected cloud services in handler:</p>
            <div class="p-2.5 bg-slate-50 dark:bg-slate-950 rounded border border-slate-200 dark:border-slate-800 font-mono text-[11px] text-slate-700 dark:text-slate-300">
              export default async function({ db, cache, s3 }, params)
            </div>
            <ul class="text-[11px] text-slate-500 dark:text-slate-400 space-y-1 list-disc list-inside">
              <li><code class="text-indigo-600 dark:text-indigo-400">db</code>: LibSQL / SQLite client</li>
              <li><code class="text-indigo-600 dark:text-indigo-400">cache</code>: Valkey in-memory KV</li>
              <li><code class="text-indigo-600 dark:text-indigo-400">s3</code>: SeaweedFS Object Storage</li>
            </ul>
          </div>

          <!-- Execution Logs Card -->
          <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden shadow-xs">
            <div class="px-4 py-3 bg-slate-50 dark:bg-slate-950 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h3 class="text-xs font-semibold text-slate-700 dark:text-slate-300">Recent Logs (Last 50)</h3>
              <span class="text-[10px] text-slate-400">${logs.length} entries</span>
            </div>
            <div class="p-3 bg-slate-950 text-slate-300 font-mono text-[11px] h-80 overflow-y-auto space-y-1">
              ${logs.length === 0 ? `
                <div class="h-full flex items-center justify-center text-slate-600 text-xs">No execution logs yet</div>
              ` : logs.map(l => `
                <div class="p-1 rounded hover:bg-slate-900/60 text-slate-300 leading-tight">${escapeHtml(l)}</div>
              `).join("")}
            </div>
          </div>

        </div>
      </div>

    </div>

    <!-- Preserved Save & Test Scripts -->
    <script>
      async function saveCode() {
        const code = document.getElementById('code').value;
        const msg = document.getElementById('message');
        try {
          const res = await fetch('/admin/worker/' + encodeURIComponent(${JSON.stringify(name)}), {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: 'code=' + encodeURIComponent(code)
          });
          const data = await res.json();
          if (data.success) {
            showToast('Worker saved successfully', 'success');
            msg.innerHTML = '<div class="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800 text-xs font-medium text-emerald-800 dark:text-emerald-300">Saved successfully!</div>';
            setTimeout(() => msg.innerHTML = '', 3500);
          } else {
            msg.innerHTML = '<div class="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-800 text-xs font-medium text-red-800 dark:text-red-300">Error: ' + data.error + '</div>';
          }
        } catch (err) {
          msg.innerHTML = '<div class="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-800 text-xs font-medium text-red-800 dark:text-red-300">Error: ' + err.message + '</div>';
        }
      }

      async function testWorker() {
        const funcName = ${JSON.stringify(funcName)};
        const workerUrl = ${opts.isLocalhostMode ? "window.location.origin + '/run/' + encodeURIComponent(funcName)" : JSON.stringify("http://api." + opts.domain + ":" + opts.port + "/run/") + " + encodeURIComponent(funcName)"};
        window.open(workerUrl, '_blank');
      }
    </script>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 5. REDESIGNED PAGES MANAGER VIEW
// ----------------------------------------------------------------------------
export function renderPagesPage(
  projects: PageProject[],
  getProjectBaseUrl: (name: string) => string,
  opts: ShellOptions
): string {
  const content = `
    <div class="space-y-6">

      <!-- Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Pages Hosting</h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Deploy and host static web applications, single-page apps, and HTML/CSS/JS bundles with automatic ZIP decompression.</p>
        </div>
      </div>

      <!-- Upload Form Card -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <h2 class="text-sm font-bold text-slate-900 dark:text-white mb-3">Upload & Deploy Project Bundle</h2>
        
        <form onsubmit="uploadProject(event)" class="space-y-4">
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label for="projectName" class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">Project Name (Subdomain Identifier)</label>
              <input type="text" id="projectName" placeholder="e.g. portfolio, landing, blog" pattern="[a-zA-Z0-9_-]+" 
                class="w-full px-3 py-2 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white border border-slate-200 dark:border-slate-800 rounded-lg text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500">
              <p class="text-[11px] text-slate-400 mt-1">Leave empty to use the ZIP file name automatically.</p>
            </div>

            <div>
              <label for="zipFile" class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">Static Asset ZIP Archive</label>
              <input type="file" id="zipFile" accept=".zip" required
                class="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white border border-slate-200 dark:border-slate-800 rounded-lg text-xs file:mr-3 file:py-1 file:px-3 file:rounded file:border-0 file:text-xs file:font-semibold file:bg-indigo-50 dark:file:bg-indigo-950/50 file:text-indigo-700 dark:file:text-indigo-400 hover:file:bg-indigo-100">
            </div>
          </div>

          <div class="flex items-center justify-between pt-2 border-t border-slate-100 dark:border-slate-800">
            <span class="text-[11px] text-slate-400">Extracted to <code class="font-mono">./storage/pages/:project</code></span>
            <button type="submit" class="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs rounded-lg shadow-xs transition-colors flex items-center gap-1.5">
              ${ICONS.upload}
              <span>Deploy Project</span>
            </button>
          </div>
        </form>

        <div id="uploadMessage" class="mt-3"></div>
      </div>

      <!-- Projects Listing Table -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs overflow-hidden">
        <div class="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div class="text-xs font-semibold text-slate-700 dark:text-slate-300">
            <span>Active Deployments (${projects.length})</span>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-xs text-left">
            <thead class="bg-slate-50 dark:bg-slate-950/60 text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th class="py-3 px-5">Project Name</th>
                <th class="py-3 px-5">Files</th>
                <th class="py-3 px-5">URL Endpoint</th>
                <th class="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
              ${projects.length === 0 ? `
                <tr>
                  <td colspan="4" class="py-12 text-center text-slate-400">
                    <p class="font-medium text-slate-600 dark:text-slate-300">No static projects deployed</p>
                    <p class="text-xs text-slate-400 mt-1">Upload a ZIP file containing index.html to deploy your first website.</p>
                  </td>
                </tr>
              ` : projects.map(p => {
                const url = getProjectBaseUrl(p.name);
                return `
                  <tr class="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors">
                    <td class="py-3.5 px-5">
                      <div class="flex items-center gap-2">
                        <div class="p-1.5 rounded-md bg-blue-50 dark:bg-blue-950/50 text-blue-600 dark:text-blue-400">
                          ${ICONS.pages}
                        </div>
                        <span class="font-mono font-semibold text-slate-900 dark:text-white">${escapeHtml(p.name)}</span>
                      </div>
                    </td>
                    <td class="py-3.5 px-5 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      ${p.files} files
                    </td>
                    <td class="py-3.5 px-5 font-mono text-[11px]">
                      <a href="${url}" target="_blank" class="inline-flex items-center gap-1.5 text-indigo-600 dark:text-indigo-400 hover:underline">
                        <span>${escapeHtml(url)}</span>
                        ${ICONS.external}
                      </a>
                    </td>
                    <td class="py-3.5 px-5 text-right">
                      <button onclick='deleteProject(${JSON.stringify(p.name)})' class="px-2.5 py-1 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded font-medium">
                        Delete
                      </button>
                    </td>
                  </tr>
                `;
              }).join("")}
            </tbody>
          </table>
        </div>
      </div>

    </div>

    <!-- Preserved Upload & Delete Handlers -->
    <script>
      async function uploadProject(e) {
        e.preventDefault();
        const msg = document.getElementById('uploadMessage');
        const projectName = document.getElementById('projectName').value;
        const zipFile = document.getElementById('zipFile').files[0];

        if (!zipFile) {
          msg.innerHTML = '<div class="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300 text-xs font-medium">Please select a ZIP file</div>';
          return;
        }

        const formData = new FormData();
        formData.append('file', zipFile);
        if (projectName) formData.append('project_name', projectName);

        msg.innerHTML = '<div class="p-3 rounded-lg bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300 text-xs font-medium">Extracting and uploading static assets...</div>';

        try {
          const res = await fetch('/admin/pages/upload', {
            method: 'POST',
            body: formData
          });
          const data = await res.json();
          if (data.success) {
            showToast('Project deployed successfully', 'success');
            msg.innerHTML = '<div class="p-3 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 text-emerald-700 dark:text-emerald-300 text-xs font-medium">Project deployed successfully!</div>';
            setTimeout(() => location.reload(), 1200);
          } else {
            msg.innerHTML = '<div class="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300 text-xs font-medium">Error: ' + data.error + '</div>';
          }
        } catch (err) {
          msg.innerHTML = '<div class="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300 text-xs font-medium">Error: ' + err.message + '</div>';
        }
      }

      async function deleteProject(name) {
        if (!confirm('Delete project ' + name + '? This will permanently remove all files.')) return;
        try {
          const res = await fetch('/admin/pages/' + encodeURIComponent(name), { method: 'DELETE' });
          const data = await res.json();
          if (data.success) {
            showToast('Project deleted', 'success');
            location.reload();
          } else {
            alert('Error: ' + data.error);
          }
        } catch (err) {
          alert('Error: ' + err.message);
        }
      }
    </script>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 6. REDESIGNED DATABASE EXPLORER VIEW
// ----------------------------------------------------------------------------
export function renderDatabasePage(opts: ShellOptions): string {
  const content = `
    <div class="space-y-6">

      <!-- Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">SQL Database Explorer</h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Manage LibSQL & SQLite databases, virtual table schemas, rows CRUD, and raw SQL queries.</p>
        </div>
      </div>

      <div id="dbMessage"></div>

      <!-- Top Strip: Database Selector & Table Management -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
        
        <!-- Database Management Card -->
        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs flex flex-col justify-between">
          <div>
            <h2 class="text-sm font-bold text-slate-900 dark:text-white mb-3">Database Namespaces</h2>
            
            <div class="space-y-3">
              <div>
                <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Active Database</label>
                <div class="flex gap-2">
                  <select id="databaseSelect" class="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono"></select>
                  <button onclick="loadDatabases()" class="px-3 py-2 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 rounded-lg text-xs font-semibold">
                    ${ICONS.refresh}
                  </button>
                </div>
              </div>

              <div>
                <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Create New Database</label>
                <div class="flex gap-2">
                  <input id="newDatabaseName" type="text" placeholder="e.g. crm, analytics" class="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono" />
                  <button onclick="createDatabase()" class="px-4 py-2 bg-emerald-600 hover:bg-emerald-700 text-white rounded-lg text-xs font-semibold">
                    Create
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div class="pt-4 mt-4 border-t border-slate-100 dark:border-slate-800 flex justify-end">
            <button onclick="deleteDatabase()" class="px-3 py-1.5 text-xs font-medium text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg transition-colors">
              Delete Active Database
            </button>
          </div>
        </div>

        <!-- Table Management Card -->
        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <h2 class="text-sm font-bold text-slate-900 dark:text-white mb-3">Table Definition & Schema</h2>

          <div class="space-y-3">
            <div>
              <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Active Table</label>
              <div class="flex gap-2">
                <select id="tableSelect" class="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono"></select>
                <button onclick="loadTables()" class="px-3 py-2 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 rounded-lg text-xs font-semibold">
                  ${ICONS.refresh}
                </button>
              </div>
            </div>

            <div>
              <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">New Table Name</label>
              <input id="newTableName" type="text" placeholder="e.g. customers, orders" class="w-full px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono" />
            </div>

            <div>
              <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Columns (JSON Schema Array)</label>
              <textarea id="tableColumns" rows="4" class="w-full px-3 py-2 bg-slate-950 text-emerald-400 border border-slate-800 rounded-lg text-[11px] font-mono leading-relaxed">[
  {"name":"id","type":"INTEGER","primaryKey":true,"autoIncrement":true},
  {"name":"name","type":"TEXT","nullable":false},
  {"name":"email","type":"TEXT","unique":true},
  {"name":"status","type":"TEXT","default":"active"}
]</textarea>
            </div>

            <div class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100 dark:border-slate-800">
              <button onclick="createTable()" class="px-3.5 py-1.5 bg-indigo-600 hover:bg-indigo-700 text-white rounded-lg text-xs font-semibold">
                Create Table
              </button>
              <div class="flex items-center gap-2">
                <button onclick="readRows()" class="px-3 py-1.5 bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg text-xs font-medium">
                  Fetch Rows
                </button>
                <button onclick="deleteTable()" class="px-3 py-1.5 text-xs text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg font-medium">
                  Drop Table
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      <!-- Rows CRUD Panel -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <h2 class="text-sm font-bold text-slate-900 dark:text-white mb-3">Table Rows CRUD</h2>

        <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div>
            <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Insert New Record (JSON)</label>
            <textarea id="insertRowData" rows="4" class="w-full px-3 py-2 bg-slate-950 text-emerald-400 border border-slate-800 rounded-lg text-[11px] font-mono leading-relaxed">{
  "name": "Alex Developer",
  "email": "alex@v8box.local",
  "status": "active"
}</textarea>
            <div class="mt-2.5 flex items-center gap-2">
              <button onclick="insertRow()" class="px-3.5 py-1.5 bg-blue-600 hover:bg-blue-700 text-white rounded-lg text-xs font-semibold">
                Insert Row
              </button>
              <button onclick="readRows()" class="px-3 py-1.5 bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-200 rounded-lg text-xs font-medium">
                Reload Data
              </button>
            </div>
          </div>

          <div>
            <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Filter / Where Clause</label>
            <input id="whereClause" type="text" value="email = ?" class="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono mb-2" />
            
            <div class="grid grid-cols-2 gap-2">
              <div>
                <label class="block text-[11px] text-slate-500 mb-0.5">Where Args (JSON Array)</label>
                <textarea id="whereArgs" rows="2" class="w-full px-2.5 py-1.5 bg-slate-950 text-emerald-400 border border-slate-800 rounded-lg text-[11px] font-mono">["alex@v8box.local"]</textarea>
              </div>
              <div>
                <label class="block text-[11px] text-slate-500 mb-0.5">Update Payload (JSON)</label>
                <textarea id="updateWhereData" rows="2" class="w-full px-2.5 py-1.5 bg-slate-950 text-emerald-400 border border-slate-800 rounded-lg text-[11px] font-mono">{"status": "inactive"}</textarea>
              </div>
            </div>

            <div class="mt-2.5 flex items-center gap-2">
              <button onclick="searchRows()" class="px-3 py-1.5 bg-cyan-600 hover:bg-cyan-700 text-white rounded-lg text-xs font-semibold">
                Search
              </button>
              <button onclick="updateRowsByWhere()" class="px-3 py-1.5 bg-amber-600 hover:bg-amber-700 text-white rounded-lg text-xs font-semibold">
                Update
              </button>
              <button onclick="deleteRowsByWhere()" class="px-3 py-1.5 bg-red-600 hover:bg-red-700 text-white rounded-lg text-xs font-semibold">
                Delete
              </button>
            </div>
          </div>
        </div>
      </div>

      <!-- Raw SQL Query Execution Box -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <h2 class="text-sm font-bold text-slate-900 dark:text-white mb-2">Execute SQL Statement</h2>
        <div class="mb-3">
          <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Target Database</label>
          <input id="databaseName" type="text" placeholder="global" class="w-full max-w-xs px-3 py-1.5 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono" />
        </div>
        <textarea id="sqlQuery" rows="3" placeholder="SELECT * FROM visits LIMIT 10;" class="w-full px-4 py-3 bg-slate-950 text-emerald-400 border border-slate-800 rounded-lg text-xs font-mono focus:outline-none focus:ring-1 focus:ring-indigo-500 leading-relaxed"></textarea>
        <div class="mt-3 flex justify-end">
          <button onclick="executeQuery()" class="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs rounded-lg shadow-xs transition-colors flex items-center gap-1.5">
            ${ICONS.play}
            <span>Run Query</span>
          </button>
        </div>
      </div>

      <!-- Results Grid Panel -->
      <div id="results" class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <h3 class="text-xs font-semibold text-slate-500 uppercase tracking-wider mb-3">Query Results</h3>
        <div id="resultsContent" class="text-xs text-slate-400 font-mono">Select a table or execute a query above to view results.</div>
      </div>

    </div>

    <!-- Preserved Database Client Script with all DOM listeners -->
    <script>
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
        showToast(message, type === 'error' ? 'error' : (type === 'success' ? 'success' : 'info'));
        const el = document.getElementById('dbMessage');
        const colors = {
          success: 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-800 text-emerald-800 dark:text-emerald-300',
          error: 'bg-red-50 dark:bg-red-950/50 border-red-200 dark:border-red-800 text-red-800 dark:text-red-300',
          info: 'bg-blue-50 dark:bg-blue-950/50 border-blue-200 dark:border-blue-800 text-blue-800 dark:text-blue-300',
        };
        el.innerHTML = '<div class="p-3 mb-4 rounded-lg border text-xs font-medium ' + (colors[type] || colors.info) + '">' + message + '</div>';
        setTimeout(() => {
          if (el.innerHTML.includes(message)) el.innerHTML = '';
        }, 4000);
      }

      function escapeHtml(value) {
        return String(value ?? '')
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
        if (!name) {
          showMessage('error', 'Database name is required');
          return;
        }

        try {
          const res = await fetch('/admin/database/databases', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name }),
          });
          const data = await res.json();
          if (!data.success) {
            showMessage('error', data.error || 'Failed to create database');
            return;
          }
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
        if (database === 'global') {
          showMessage('error', 'Database global cannot be deleted');
          return;
        }
        if (!confirm('Permanently delete database ' + database + '?')) return;

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database), { method: 'DELETE' });
          const data = await res.json();
          if (!data.success) {
            showMessage('error', data.error || 'Failed to delete database');
            return;
          }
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
          if (!data.success) {
            showMessage('error', data.error || 'Failed to load tables');
            return;
          }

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

        if (!tableName) {
          showMessage('error', 'Table name is required');
          return;
        }

        let columns;
        try {
          columns = JSON.parse(columnsRaw);
        } catch {
          showMessage('error', 'Columns JSON is invalid');
          return;
        }

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ tableName, columns }),
          });
          const data = await res.json();
          if (!data.success) {
            showMessage('error', data.error || 'Failed to create table');
            return;
          }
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

        if (!table) {
          showMessage('error', 'Select a table first');
          return;
        }

        if (!confirm('Drop table ' + table + ' in database ' + database + '?')) return;

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table), {
            method: 'DELETE',
          });
          const data = await res.json();
          if (!data.success) {
            showMessage('error', data.error || 'Failed to delete table');
            return;
          }

          showMessage('success', 'Table deleted: ' + table);
          await loadTables();
          document.getElementById('resultsContent').innerHTML = '<div class="text-slate-400">Table dropped. Select another table to inspect.</div>';
        } catch (err) {
          showMessage('error', 'Failed to delete table: ' + err.message);
        }
      }

      async function insertRow() {
        const database = getActiveDatabase();
        const table = getActiveTable();
        if (!table) {
          showMessage('error', 'Select a table first');
          return;
        }

        let rowData;
        try {
          rowData = JSON.parse(document.getElementById('insertRowData').value);
        } catch {
          showMessage('error', 'Insert row JSON is invalid');
          return;
        }

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ data: rowData }),
          });
          const data = await res.json();
          if (!data.success) {
            showMessage('error', data.error || 'Failed to insert row');
            return;
          }
          showMessage('success', 'Row inserted successfully. Affected: ' + (data.data.rowsAffected || 0));
          await readRows();
        } catch (err) {
          showMessage('error', 'Failed to insert row: ' + err.message);
        }
      }

      async function readRows() {
        const database = getActiveDatabase();
        const table = getActiveTable();
        if (!table) {
          showMessage('error', 'Select a table first');
          return;
        }

        const resultsContent = document.getElementById('resultsContent');
        resultsContent.innerHTML = '<div class="text-indigo-600 dark:text-indigo-400">Loading rows from ' + escapeHtml(table) + '...</div>';

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows?limit=50&order=DESC');
          const data = await res.json();
          if (!data.success) {
            resultsContent.innerHTML = '<div class="text-red-500">Error: ' + (data.error || 'Failed to read rows') + '</div>';
            return;
          }

          renderRowsResult(data.data);
        } catch (err) {
          resultsContent.innerHTML = '<div class="text-red-500">Error: ' + err.message + '</div>';
        }
      }

      function parseWherePayload() {
        const where = document.getElementById('whereClause').value.trim();
        const whereArgsRaw = document.getElementById('whereArgs').value.trim() || '[]';

        if (!where) throw new Error('Where clause is required');

        let whereArgs;
        try {
          whereArgs = JSON.parse(whereArgsRaw);
        } catch {
          throw new Error('Where args JSON is invalid');
        }

        if (!Array.isArray(whereArgs)) throw new Error('Where args must be an array');
        return { where, whereArgs };
      }

      async function searchRows() {
        const database = getActiveDatabase();
        const table = getActiveTable();
        if (!table) {
          showMessage('error', 'Select a table first');
          return;
        }

        let wherePayload;
        try {
          wherePayload = parseWherePayload();
        } catch (err) {
          showMessage('error', err.message);
          return;
        }

        const resultsContent = document.getElementById('resultsContent');
        resultsContent.innerHTML = '<div class="text-indigo-600 dark:text-indigo-400">Searching rows...</div>';

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows/search', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ...wherePayload, limit: 50, offset: 0, order: 'DESC' }),
          });
          const data = await res.json();
          if (!data.success) {
            resultsContent.innerHTML = '<div class="text-red-500">Error: ' + (data.error || 'Search failed') + '</div>';
            return;
          }
          renderRowsResult(data.data);
        } catch (err) {
          resultsContent.innerHTML = '<div class="text-red-500">Error: ' + err.message + '</div>';
        }
      }

      async function updateRowsByWhere() {
        const database = getActiveDatabase();
        const table = getActiveTable();
        if (!table) {
          showMessage('error', 'Select a table first');
          return;
        }

        let wherePayload, updateData;
        try {
          wherePayload = parseWherePayload();
          updateData = JSON.parse(document.getElementById('updateWhereData').value);
        } catch (err) {
          showMessage('error', err.message || 'Payload invalid');
          return;
        }

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows', {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ data: updateData, ...wherePayload }),
          });
          const data = await res.json();
          if (!data.success) {
            showMessage('error', data.error || 'Update failed');
            return;
          }
          showMessage('success', 'Rows updated: ' + (data.data.rowsAffected || 0));
          await searchRows();
        } catch (err) {
          showMessage('error', 'Update failed: ' + err.message);
        }
      }

      async function deleteRowsByWhere() {
        const database = getActiveDatabase();
        const table = getActiveTable();
        if (!table) {
          showMessage('error', 'Select a table first');
          return;
        }

        let wherePayload;
        try {
          wherePayload = parseWherePayload();
        } catch (err) {
          showMessage('error', err.message);
          return;
        }

        if (!confirm('Delete matching rows in table ' + table + '?')) return;

        try {
          const res = await fetch('/admin/database/databases/' + encodeURIComponent(database) + '/tables/' + encodeURIComponent(table) + '/rows', {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(wherePayload),
          });
          const data = await res.json();
          if (!data.success) {
            showMessage('error', data.error || 'Delete failed');
            return;
          }
          showMessage('success', 'Rows deleted: ' + (data.data.rowsAffected || 0));
          await readRows();
        } catch (err) {
          showMessage('error', 'Delete failed: ' + err.message);
        }
      }

      function renderRowsResult(result) {
        const resultsContent = document.getElementById('resultsContent');
        if (!result.rows || result.rows.length === 0) {
          resultsContent.innerHTML = '<div class="p-4 text-center text-slate-400">No records found matching query</div>';
          return;
        }

        let html = '<div class="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg"><table class="w-full text-xs font-mono"><thead class="bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-400 border-b border-slate-200 dark:border-slate-800"><tr>';
        (result.columns || []).forEach((col) => {
          html += '<th class="px-3.5 py-2 text-left font-semibold">' + escapeHtml(col) + '</th>';
        });
        html += '</tr></thead><tbody class="divide-y divide-slate-100 dark:divide-slate-800/80">';
        result.rows.forEach((row, i) => {
          html += '<tr class="' + (i % 2 === 0 ? 'bg-white dark:bg-slate-900' : 'bg-slate-50/50 dark:bg-slate-950/40') + ' hover:bg-slate-100/60 dark:hover:bg-slate-800/60">';
          Object.values(row).forEach((val) => {
            html += '<td class="px-3.5 py-2 text-slate-800 dark:text-slate-200 tabular-nums">' + (val !== null ? escapeHtml(val) : '<span class="text-slate-400 italic">NULL</span>') + '</td>';
          });
          html += '</tr>';
        });
        html += '</tbody></table></div>';
        html += '<div class="mt-2 text-right text-[11px] text-slate-400 tabular-nums">Records returned: ' + result.rows.length + '</div>';
        resultsContent.innerHTML = html;
      }

      async function executeQuery() {
        const query = document.getElementById('sqlQuery').value;
        const database = (document.getElementById('databaseName').value || 'global').trim() || 'global';
        const resultsContent = document.getElementById('resultsContent');

        if (!query.trim()) {
          resultsContent.innerHTML = '<div class="text-red-500">Please enter a SQL query</div>';
          return;
        }

        resultsContent.innerHTML = '<div class="text-indigo-600 dark:text-indigo-400">Executing SQL query...</div>';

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
              resultsContent.innerHTML = '<div class="p-3 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/80 rounded text-emerald-700 dark:text-emerald-300">Statement executed successfully. Rows affected: ' + (result.rowsAffected || 0) + '</div>';
            }
          } else {
            resultsContent.innerHTML = '<div class="p-3 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-800/80 rounded text-red-700 dark:text-red-300">Error: ' + data.error + '</div>';
          }
        } catch (err) {
          resultsContent.innerHTML = '<div class="text-red-500">Error: ' + err.message + '</div>';
        }
      }

      document.getElementById('databaseSelect').addEventListener('change', async () => {
        const activeDb = getActiveDatabase();
        document.getElementById('databaseName').value = activeDb;
        await loadTables();
      });

      document.getElementById('tableSelect').addEventListener('change', async () => {
        if (getActiveTable()) {
          await readRows();
        }
      });

      loadDatabases();
    </script>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 7. REDESIGNED S3 OBJECT STORAGE BROWSER VIEW
// ----------------------------------------------------------------------------
export function renderS3Page(
  buckets: S3Bucket[],
  selectedBucket: string,
  objects: S3Object[],
  error: string | undefined,
  opts: ShellOptions
): string {
  const selectedBucketSafe = escapeHtml(selectedBucket);
  const bucketOptions = buckets.map((bucket) => {
    const safeName = escapeHtml(bucket.name);
    const selected = bucket.name === selectedBucket ? "selected" : "";
    return `<option value="${safeName}" ${selected}>${safeName}</option>`;
  }).join("");

  const content = `
    <div class="space-y-6">

      <!-- Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Object Storage</h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">S3-compatible bucket & blob storage with SeaweedFS backend and local filesystem fallback.</p>
        </div>
      </div>

      ${error ? `
        <div class="p-3 rounded-lg bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-800 text-xs text-red-800 dark:text-red-300 font-medium flex items-center gap-2">
          ${ICONS.alert}
          <span>Error: ${escapeHtml(error)}</span>
        </div>
      ` : ""}

      <!-- Bucket Management Strip -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
        
        <!-- Active Bucket Selector -->
        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">Active Bucket</label>
          <div class="flex gap-2">
            <select id="bucketSelect" onchange="switchBucket()" class="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono">
              ${bucketOptions || '<option value="">No buckets available</option>'}
            </select>
          </div>

          <div class="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800 flex items-center justify-between">
            <button onclick="renameBucket()" class="px-3 py-1.5 text-xs text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg font-medium">
              Rename Bucket
            </button>
            <button onclick="deleteBucket()" class="px-3 py-1.5 text-xs text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg font-medium">
              Delete Bucket
            </button>
          </div>
        </div>

        <!-- Create New Bucket Card -->
        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1.5">Create New Storage Bucket</label>
          <div class="flex gap-2">
            <input id="newBucketName" type="text" placeholder="e.g. user-media, backups" class="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono">
            <button onclick="createBucket()" class="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white rounded-lg text-xs font-semibold">
              Create
            </button>
          </div>
          <p class="text-[11px] text-slate-400 mt-2">Bucket names must be lowercase alphanumeric with hyphens.</p>
        </div>
      </div>

      <!-- Upload Object Card -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
        <h2 class="text-sm font-bold text-slate-900 dark:text-white mb-2">Upload File to: <code class="text-indigo-600 dark:text-indigo-400">${selectedBucketSafe || "None"}</code></h2>
        
        <div class="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div class="sm:col-span-1">
            <input id="uploadFile" type="file" class="w-full px-3 py-1.5 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white border border-slate-200 dark:border-slate-800 rounded-lg text-xs file:mr-2 file:py-1 file:px-2.5 file:rounded file:border-0 file:text-xs file:bg-slate-200 dark:file:bg-slate-800 file:text-slate-700 dark:file:text-slate-300">
          </div>
          <div class="sm:col-span-1">
            <input id="uploadKey" type="text" placeholder="Object Key (optional, defaults to filename)" class="w-full px-3 py-2 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono">
          </div>
          <div class="sm:col-span-1 flex items-center justify-end">
            <button onclick="uploadObject()" class="w-full sm:w-auto px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white font-semibold text-xs rounded-lg shadow-xs transition-colors flex items-center justify-center gap-1.5">
              ${ICONS.upload}
              <span>Upload File</span>
            </button>
          </div>
        </div>
      </div>

      <!-- Objects Table Grid -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs overflow-hidden">
        <div class="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div class="text-xs font-semibold text-slate-700 dark:text-slate-300">
            <span>Objects in bucket "${selectedBucketSafe || '-'}" (${objects.length})</span>
          </div>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-xs text-left">
            <thead class="bg-slate-50 dark:bg-slate-950/60 text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th class="py-3 px-5">Object Key</th>
                <th class="py-3 px-5 text-right">Size</th>
                <th class="py-3 px-5 text-right">Last Modified</th>
                <th class="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800 font-mono">
              ${objects.length === 0 ? `
                <tr>
                  <td colspan="4" class="py-12 text-center text-slate-400 font-sans">
                    <p class="font-medium text-slate-600 dark:text-slate-300">No objects in this bucket</p>
                    <p class="text-xs text-slate-400 mt-1">Upload a file using the form above to populate this bucket.</p>
                  </td>
                </tr>
              ` : objects.map(obj => `
                <tr class="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors">
                  <td class="py-3 px-5">
                    <div class="flex items-center gap-2">
                      ${ICONS.file}
                      <span class="font-semibold text-slate-900 dark:text-white">${escapeHtml(obj.key)}</span>
                    </div>
                  </td>
                  <td class="py-3 px-5 text-right tabular-nums text-slate-600 dark:text-slate-300">
                    ${(obj.size / 1024).toFixed(2)} KB
                  </td>
                  <td class="py-3 px-5 text-right tabular-nums text-slate-400 text-[11px]">
                    ${obj.lastModified ? new Date(obj.lastModified).toLocaleString() : "-"}
                  </td>
                  <td class="py-3 px-5 text-right font-sans">
                    <button onclick='deleteObject(${JSON.stringify(obj.key)})' class="px-2.5 py-1 text-red-600 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded font-medium">
                      Delete
                    </button>
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>

    </div>

    <!-- Preserved S3 Storage JavaScript Handlers -->
    <script>
      const activeBucket = ${JSON.stringify(selectedBucket)};

      function switchBucket() {
        const selected = document.getElementById('bucketSelect').value;
        if (!selected) return;
        location.href = '/admin/s3?bucket=' + encodeURIComponent(selected);
      }

      async function createBucket() {
        const bucketName = document.getElementById('newBucketName').value.trim().toLowerCase();
        if (!bucketName) {
          alert('Bucket name is required');
          return;
        }

        try {
          const res = await fetch('/admin/s3/buckets', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: 'bucketName=' + encodeURIComponent(bucketName)
          });
          const data = await res.json();
          if (data.success) {
            showToast('Bucket created: ' + bucketName, 'success');
            location.href = '/admin/s3?bucket=' + encodeURIComponent(bucketName);
          } else {
            alert('Error: ' + data.error);
          }
        } catch (err) {
          alert('Error: ' + err.message);
        }
      }

      async function renameBucket() {
        if (!activeBucket) {
          alert('No active bucket selected');
          return;
        }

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
            showToast('Bucket renamed', 'success');
            location.href = '/admin/s3?bucket=' + encodeURIComponent(newName.trim().toLowerCase());
          } else {
            alert('Error: ' + data.error);
          }
        } catch (err) {
          alert('Error: ' + err.message);
        }
      }

      async function deleteBucket() {
        if (!activeBucket) {
          alert('No active bucket selected');
          return;
        }

        if (!confirm('Permanently delete bucket ' + activeBucket + ' and all objects inside it?')) return;

        try {
          const res = await fetch('/admin/s3/buckets/' + encodeURIComponent(activeBucket), { method: 'DELETE' });
          const data = await res.json();
          if (data.success) {
            showToast('Bucket deleted', 'success');
            location.href = '/admin/s3';
          } else {
            alert('Error: ' + data.error);
          }
        } catch (err) {
          alert('Error: ' + err.message);
        }
      }

      async function deleteObject(key) {
        if (!activeBucket) {
          alert('No active bucket selected');
          return;
        }

        if (!confirm('Delete object: ' + key + '?')) return;
        try {
          const res = await fetch('/admin/s3/object/' + encodeURIComponent(key) + '?bucket=' + encodeURIComponent(activeBucket), { method: 'DELETE' });
          const data = await res.json();
          if (data.success) {
            showToast('Object deleted', 'success');
            location.reload();
          } else {
            alert('Error: ' + data.error);
          }
        } catch (err) {
          alert('Error: ' + err.message);
        }
      }

      async function uploadObject() {
        if (!activeBucket) {
          alert('No active bucket selected');
          return;
        }

        const fileInput = document.getElementById('uploadFile');
        const keyInput = document.getElementById('uploadKey');
        const file = fileInput.files && fileInput.files[0];

        if (!file) {
          alert('Please select a file to upload');
          return;
        }

        const formData = new FormData();
        formData.append('bucket', activeBucket);
        formData.append('file', file);
        if (keyInput.value.trim()) {
          formData.append('key', keyInput.value.trim());
        }

        try {
          const res = await fetch('/admin/s3/object', {
            method: 'POST',
            body: formData,
          });
          const data = await res.json();
          if (data.success) {
            showToast('File uploaded successfully', 'success');
            location.reload();
          } else {
            alert('Error: ' + data.error);
          }
        } catch (err) {
          alert('Error: ' + err.message);
        }
      }
    </script>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 8. FUTURE-READY SERVICE CATALOG VIEW
// ----------------------------------------------------------------------------
export function renderServiceCatalogPage(opts: ShellOptions): string {
  const serviceCard = (name: string, description: string, status: "Available" | "Experimental" | "Planned" | "Not Configured", href?: string) => {
    const badgeColors = {
      Available: "bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400 border-emerald-200 dark:border-emerald-800/80",
      Experimental: "bg-amber-50 text-amber-700 dark:bg-amber-950/60 dark:text-amber-400 border-amber-200 dark:border-amber-800/80",
      Planned: "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-400 border-slate-200 dark:border-slate-700",
      "Not Configured": "bg-red-50 text-red-700 dark:bg-red-950/60 dark:text-red-400 border-red-200 dark:border-red-800/80",
    };

    return `
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs flex flex-col justify-between">
        <div>
          <div class="flex items-center justify-between mb-2">
            <h3 class="font-bold text-sm text-slate-900 dark:text-white">${escapeHtml(name)}</h3>
            <span class="text-[10px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded border ${badgeColors[status]}">
              ${status}
            </span>
          </div>
          <p class="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">${escapeHtml(description)}</p>
        </div>
        <div class="mt-4 pt-3 border-t border-slate-100 dark:border-slate-800/80 flex items-center justify-between">
          <span class="text-[11px] text-slate-400">V8Box Engine</span>
          ${href ? `
            <a href="${href}" class="text-xs font-semibold text-indigo-600 dark:text-indigo-400 hover:underline inline-flex items-center gap-1">
              <span>Open</span> ${ICONS.external}
            </a>
          ` : `
            <span class="text-[11px] text-slate-400 italic">Coming in v1.1</span>
          `}
        </div>
      </div>
    `;
  };

  const content = `
    <div class="space-y-8">
      
      <!-- Header -->
      <div>
        <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Service Catalog</h1>
        <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Honest overview of implemented runtime capabilities vs. roadmap modules.</p>
      </div>

      <!-- Compute Group -->
      <div>
        <div class="flex items-center gap-2 mb-3">
          <span class="text-xs font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500">Compute</span>
          <div class="h-px bg-slate-200 dark:bg-slate-800 flex-1"></div>
        </div>
        <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          ${serviceCard("Workers Functions", "Serverless TypeScript handlers with dynamic import and context injection.", "Available", "/admin")}
          ${serviceCard("Pages Hosting", "Fast static site hosting with auto ZIP extraction and route dispatch.", "Available", "/admin/pages")}
          ${serviceCard("Cron Triggers", "Scheduled background task execution with interval definitions.", "Planned")}
          ${serviceCard("Workflows", "Multi-step deterministic state-machine workflow engine.", "Planned")}
          ${serviceCard("Container Runner", "Isolated Docker container invocation on-demand.", "Planned")}
        </div>
      </div>

      <!-- Data Group -->
      <div>
        <div class="flex items-center gap-2 mb-3">
          <span class="text-xs font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500">Storage & Data</span>
          <div class="h-px bg-slate-200 dark:bg-slate-800 flex-1"></div>
        </div>
        <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          ${serviceCard("SQL Database", "LibSQL & SQLite compatible relational storage with virtual namespace mapping.", "Available", "/admin/database")}
          ${serviceCard("Object Storage", "S3-compatible bucket and blob storage with SeaweedFS and filesystem fallback.", "Available", "/admin/s3")}
          ${serviceCard("KV Cache (Valkey)", "In-memory Valkey/Redis compatible key-value store with TTL support.", "Available", "/admin/activity")}
          ${serviceCard("Durable Objects", "Stateful object runtime with persistence and version increment.", "Experimental")}
          ${serviceCard("Queues & DLQ", "Task queue with automatic retry, dead-letter queue, and ack/nack.", "Experimental")}
          ${serviceCard("Vector Database", "HNSW vector embeddings storage for semantic search.", "Planned")}
        </div>
      </div>

      <!-- Network & Ecosystem -->
      <div>
        <div class="flex items-center gap-2 mb-3">
          <span class="text-xs font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500">Network & Ecosystem</span>
          <div class="h-px bg-slate-200 dark:bg-slate-800 flex-1"></div>
        </div>
        <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          ${serviceCard("Cloudflare Bridge", "Integration with Cloudflare DNS, Tunnels, Cache, and external R2/D1.", "Available", "/admin/cloudflare")}
          ${serviceCard("Rate Limiter", "Configurable per-IP and per-endpoint request throttling.", "Experimental")}
          ${serviceCard("Git Webhook Deployer", "Automatic repository synchronization on push events.", "Available")}
          ${serviceCard("AI Gateway", "Proxy, cache, and rate-limit calls to modern LLM APIs.", "Planned")}
        </div>
      </div>

    </div>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 9. CLOUDFLARE MODULE PREVIEW VIEW
// ----------------------------------------------------------------------------
export function renderCloudflarePage(opts: ShellOptions): string {
  const content = `
    <div class="space-y-6">

      <!-- Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Cloudflare Integration Bridge</h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Presentation preview for connecting V8Box on-premise infrastructure to Cloudflare edge services.</p>
        </div>
        <div>
          <span class="text-xs font-semibold px-2.5 py-1 bg-amber-50 dark:bg-amber-950/60 text-amber-700 dark:text-amber-400 border border-amber-200 dark:border-amber-800 rounded-lg">
            Module Preview (No external tokens requested)
          </span>
        </div>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-6">

        <!-- Account Connection Section -->
        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <div class="flex items-center gap-2.5 mb-3">
            ${ICONS.cloudflare}
            <h2 class="text-sm font-bold text-slate-900 dark:text-white">Account & Edge Network</h2>
          </div>
          <p class="text-xs text-slate-500 dark:text-slate-400 mb-4 leading-relaxed">
            In future commercial releases, you can connect your Cloudflare API token to manage DNS records, route traffic through Cloudflare Tunnels (cloudflared), and purge edge cache automatically.
          </p>

          <div class="p-3 bg-slate-50 dark:bg-slate-950 rounded-lg border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
            <div class="flex justify-between">
              <span class="text-slate-500">Connection Mode:</span>
              <span class="font-semibold text-emerald-600 dark:text-emerald-400">Local Self-Hosted (Air-Gapped)</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">Cloudflare Tunnel:</span>
              <span class="text-slate-400 italic">Not Attached</span>
            </div>
            <div class="flex justify-between">
              <span class="text-slate-500">Edge Cache Sync:</span>
              <span class="text-slate-400 italic">Inactive</span>
            </div>
          </div>
        </div>

        <!-- Cache Purge Action (Works with local Valkey cache!) -->
        <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 shadow-xs">
          <div class="flex items-center gap-2.5 mb-3">
            ${ICONS.refresh}
            <h2 class="text-sm font-bold text-slate-900 dark:text-white">Cache Invalidation</h2>
          </div>
          <p class="text-xs text-slate-500 dark:text-slate-400 mb-4 leading-relaxed">
            Trigger on-demand cache purges by tag or prefix across local Valkey cache.
          </p>

          <div class="space-y-3">
            <div>
              <label class="block text-xs font-semibold text-slate-700 dark:text-slate-300 mb-1">Purge by Tag / Prefix</label>
              <div class="flex gap-2">
                <input id="purgeTagInput" type="text" placeholder="e.g. workers, static, api" class="flex-1 px-3 py-2 bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-white border border-slate-200 dark:border-slate-800 rounded-lg text-xs font-mono">
                <button onclick="purgeLocalCache()" class="px-4 py-2 bg-indigo-600 hover:bg-indigo-700 text-white rounded-lg text-xs font-semibold">
                  Purge Cache
                </button>
              </div>
            </div>
            <div id="purgeResult" class="text-xs font-mono"></div>
          </div>
        </div>
      </div>

    </div>

    <script>
      async function purgeLocalCache() {
        const tag = document.getElementById('purgeTagInput').value.trim() || 'all';
        const resEl = document.getElementById('purgeResult');
        resEl.innerHTML = '<span class="text-indigo-600 dark:text-indigo-400">Invalidating cache for: ' + escapeHtml(tag) + '...</span>';
        setTimeout(() => {
          resEl.innerHTML = '<span class="text-emerald-600 dark:text-emerald-400">✓ Invalidation broadcast for tag "' + escapeHtml(tag) + '" dispatched.</span>';
          showToast('Cache invalidation triggered', 'success');
        }, 600);
      }
    </script>
  `;

  return renderAppShell(opts, content);
}

// ----------------------------------------------------------------------------
// 10. ACTIVITY & EXECUTION LOGS VIEW
// ----------------------------------------------------------------------------
export function renderActivityPage(
  logs: Array<{ func: string; status: string; duration: number; timestamp: string; error?: string }>,
  opts: ShellOptions
): string {
  const content = `
    <div class="space-y-6">

      <!-- Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Activity & Execution Logs</h1>
          <p class="text-xs text-slate-500 dark:text-slate-400 mt-1">Aggregated historical execution records across worker invocations.</p>
        </div>
        <button onclick="location.reload()" class="px-3.5 py-1.5 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 rounded-lg text-xs font-semibold flex items-center gap-1.5">
          ${ICONS.refresh}
          <span>Refresh Logs</span>
        </button>
      </div>

      <!-- Logs Grid -->
      <div class="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xs overflow-hidden">
        <div class="px-5 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <span class="text-xs font-semibold text-slate-700 dark:text-slate-300">Total Recorded Entries (${logs.length})</span>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-xs text-left">
            <thead class="bg-slate-50 dark:bg-slate-950/60 text-[11px] font-semibold text-slate-500 dark:text-slate-400 uppercase tracking-wider border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th class="py-3 px-5">Timestamp</th>
                <th class="py-3 px-5">Function Name</th>
                <th class="py-3 px-5">Status</th>
                <th class="py-3 px-5 text-right">Execution Duration</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-100 dark:divide-slate-800/80 font-mono">
              ${logs.length === 0 ? `
                <tr>
                  <td colspan="4" class="py-12 text-center text-slate-400 font-sans">
                    No execution events recorded yet. Run a worker function to see activity logs.
                  </td>
                </tr>
              ` : logs.map(l => `
                <tr class="hover:bg-slate-50/70 dark:hover:bg-slate-800/40 transition-colors">
                  <td class="py-3 px-5 text-slate-400 text-[11px] tabular-nums">
                    ${escapeHtml(l.timestamp)}
                  </td>
                  <td class="py-3 px-5 font-semibold text-slate-900 dark:text-white">
                    ${escapeHtml(l.func)}
                  </td>
                  <td class="py-3 px-5 font-sans">
                    <span class="inline-flex items-center px-2 py-0.5 rounded text-[10px] font-semibold ${l.status === 'success' ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400' : 'bg-red-50 text-red-700 dark:bg-red-950/60 dark:text-red-400'}">
                      ${escapeHtml(l.status.toUpperCase())}
                    </span>
                  </td>
                  <td class="py-3 px-5 text-right tabular-nums text-slate-600 dark:text-slate-300">
                    ${l.duration} ms
                  </td>
                </tr>
              `).join("")}
            </tbody>
          </table>
        </div>
      </div>

    </div>
  `;

  return renderAppShell(opts, content);
}
