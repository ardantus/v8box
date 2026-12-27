// V8Box Design System CSS — Light & Dark mode, compact enterprise developer platform

export const V8BOX_STYLES = `
:root {
  --brand-indigo: #4F46E5;
  --brand-indigo-hover: #4338CA;
  --brand-indigo-soft: rgba(79, 70, 229, 0.10);
  --dark-navy: #111827;
  --secondary-blue: #2563EB;
  --secondary-blue-soft: rgba(37, 99, 235, 0.10);

  --bg-app: #F8FAFC;
  --bg-surface: #FFFFFF;
  --bg-subtle: #F1F5F9;
  --bg-elevated: #FFFFFF;
  --bg-code: #0F172A;
  --text-code: #E2E8F0;

  --border: #E2E8F0;
  --border-strong: #CBD5E1;

  --text-primary: #0F172A;
  --text-secondary: #64748B;
  --text-muted: #94A3B8;

  --success: #16A34A;
  --success-soft: rgba(22, 163, 74, 0.12);
  --warning: #D97706;
  --warning-soft: rgba(217, 119, 6, 0.12);
  --error: #DC2626;
  --error-soft: rgba(220, 38, 38, 0.12);

  --sidebar-width: 248px;
  --header-height: 54px;
  --radius-sm: 6px;
  --radius-md: 8px;
  --radius-lg: 10px;
  --shadow-sm: 0 1px 2px rgba(15, 23, 42, 0.05);
  --shadow-md: 0 4px 12px rgba(15, 23, 42, 0.08);
  --font-sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
  --font-mono: 'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}

html.dark {
  --bg-app: #0B1120;
  --bg-surface: #111827;
  --bg-subtle: #1E293B;
  --bg-elevated: #1E293B;
  --bg-code: #090D16;
  --text-code: #E2E8F0;

  --border: #1F2937;
  --border-strong: #334155;

  --text-primary: #F8FAFC;
  --text-secondary: #94A3B8;
  --text-muted: #64748B;

  --brand-indigo-soft: rgba(99, 102, 241, 0.16);
  --secondary-blue-soft: rgba(59, 130, 246, 0.16);
  --shadow-sm: 0 1px 2px rgba(0, 0, 0, 0.35);
  --shadow-md: 0 6px 16px rgba(0, 0, 0, 0.45);
}

*, *::before, *::after {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  font-family: var(--font-sans);
  font-size: 14px;
  line-height: 1.5;
  color: var(--text-primary);
  background-color: var(--bg-app);
  -webkit-font-smoothing: antialiased;
}

a {
  color: inherit;
  text-decoration: none;
}

button, input, select, textarea {
  font-family: inherit;
  font-size: inherit;
  color: inherit;
}

:focus-visible {
  outline: 2px solid var(--brand-indigo);
  outline-offset: 2px;
}

.v8-icon {
  display: inline-block;
  vertical-align: middle;
  flex-shrink: 0;
}

/* App Shell */
.v8-shell {
  display: flex;
  min-height: 100vh;
}

/* Sidebar */
.v8-sidebar {
  width: var(--sidebar-width);
  background: var(--bg-surface);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  position: fixed;
  top: 0;
  bottom: 0;
  left: 0;
  z-index: 40;
  transition: transform 0.2s ease, width 0.2s ease;
}

.v8-sidebar-header {
  height: var(--header-height);
  padding: 0 14px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.v8-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 15px;
  letter-spacing: -0.01em;
}

.v8-brand-tag {
  font-size: 10px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--brand-indigo);
  background: var(--brand-indigo-soft);
  padding: 2px 6px;
  border-radius: 4px;
}

.v8-nav-search {
  padding: 10px 12px 6px;
}

.v8-nav-search-input {
  width: 100%;
  padding: 6px 10px 6px 30px;
  font-size: 12.5px;
  background: var(--bg-subtle);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  color: var(--text-primary);
}

.v8-nav-search-wrap {
  position: relative;
}

.v8-nav-search-wrap .v8-icon {
  position: absolute;
  left: 9px;
  top: 50%;
  transform: translateY(-50%);
  color: var(--text-muted);
  pointer-events: none;
}

.v8-nav {
  flex: 1;
  overflow-y: auto;
  padding: 6px 10px 16px;
}

.v8-nav-group {
  margin-bottom: 12px;
}

.v8-nav-group-title {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--text-muted);
  padding: 6px 8px 4px;
}

.v8-nav-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 7px 9px;
  border-radius: var(--radius-sm);
  font-size: 13px;
  font-weight: 500;
  color: var(--text-secondary);
  transition: background-color 0.12s ease, color 0.12s ease;
  margin-bottom: 2px;
}

.v8-nav-item-left {
  display: flex;
  align-items: center;
  gap: 9px;
  min-width: 0;
}

.v8-nav-item-left span {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

a.v8-nav-item:hover {
  background: var(--bg-subtle);
  color: var(--text-primary);
}

a.v8-nav-item.active {
  background: var(--brand-indigo-soft);
  color: var(--brand-indigo);
  font-weight: 600;
}

.v8-nav-item.disabled {
  opacity: 0.62;
  cursor: not-allowed;
  user-select: none;
}

.v8-planned-pill {
  font-size: 10px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--bg-subtle);
  color: var(--text-muted);
  border: 1px solid var(--border);
  flex-shrink: 0;
}

.v8-sidebar-footer {
  padding: 10px 12px;
  border-top: 1px solid var(--border);
  font-size: 12px;
  color: var(--text-secondary);
  display: flex;
  align-items: center;
  justify-content: space-between;
}

/* Main Area */
.v8-main {
  flex: 1;
  margin-left: var(--sidebar-width);
  display: flex;
  flex-direction: column;
  min-width: 0;
  transition: margin-left 0.2s ease;
}

body.sidebar-collapsed .v8-sidebar {
  transform: translateX(-100%);
}

body.sidebar-collapsed .v8-main {
  margin-left: 0;
}

/* Header */
.v8-header {
  height: var(--header-height);
  background: var(--bg-surface);
  border-bottom: 1px solid var(--border);
  padding: 0 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  position: sticky;
  top: 0;
  z-index: 30;
}

.v8-header-left {
  display: flex;
  align-items: center;
  gap: 12px;
  min-width: 0;
}

.v8-breadcrumbs {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 13px;
  color: var(--text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.v8-breadcrumbs a:hover {
  color: var(--text-primary);
}

.v8-breadcrumbs .current {
  color: var(--text-primary);
  font-weight: 600;
}

.v8-header-right {
  display: flex;
  align-items: center;
  gap: 8px;
}

/* Content */
.v8-content {
  padding: 24px;
  max-width: 1440px;
  width: 100%;
  margin: 0 auto;
}

.v8-page-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  margin-bottom: 20px;
  flex-wrap: wrap;
}

.v8-page-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--text-primary);
}

.v8-page-desc {
  margin: 4px 0 0;
  font-size: 13px;
  color: var(--text-secondary);
}

/* Cards & Panels */
.v8-card {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  box-shadow: var(--shadow-sm);
}

.v8-card-header {
  padding: 14px 18px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}

.v8-card-title {
  margin: 0;
  font-size: 14px;
  font-weight: 600;
  color: var(--text-primary);
  display: flex;
  align-items: center;
  gap: 8px;
}

.v8-card-body {
  padding: 18px;
}

/* Grids */
.v8-grid {
  display: grid;
  gap: 16px;
}

.v8-grid-2 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.v8-grid-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.v8-grid-4 { grid-template-columns: repeat(4, minmax(0, 1fr)); }

/* Stat Cards */
.v8-stat {
  background: var(--bg-surface);
  border: 1px solid var(--border);
  border-radius: var(--radius-md);
  padding: 16px 18px;
  display: flex;
  flex-direction: column;
  gap: 6px;
}

.v8-stat-label {
  font-size: 12px;
  font-weight: 500;
  color: var(--text-secondary);
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.v8-stat-value {
  font-size: 24px;
  font-weight: 700;
  letter-spacing: -0.02em;
  color: var(--text-primary);
}

.v8-stat-meta {
  font-size: 12px;
  color: var(--text-muted);
}

/* Buttons */
.v8-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 7px 13px;
  min-height: 34px;
  font-size: 13px;
  font-weight: 500;
  border-radius: var(--radius-sm);
  border: 1px solid var(--border-strong);
  background: var(--bg-surface);
  color: var(--text-primary);
  cursor: pointer;
  transition: background-color 0.12s ease, border-color 0.12s ease, color 0.12s ease;
  white-space: nowrap;
}

.v8-btn:hover {
  background: var(--bg-subtle);
}

.v8-btn:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.v8-btn-primary {
  background: var(--brand-indigo);
  border-color: var(--brand-indigo);
  color: #FFFFFF;
}

.v8-btn-primary:hover {
  background: var(--brand-indigo-hover);
  border-color: var(--brand-indigo-hover);
}

.v8-btn-secondary {
  background: var(--secondary-blue);
  border-color: var(--secondary-blue);
  color: #FFFFFF;
}

.v8-btn-secondary:hover {
  background: #1D4ED8;
}

.v8-btn-danger {
  background: transparent;
  border-color: rgba(220, 38, 38, 0.35);
  color: var(--error);
}

.v8-btn-danger:hover {
  background: var(--error-soft);
}

.v8-btn-danger-solid {
  background: var(--error);
  border-color: var(--error);
  color: #FFFFFF;
}

.v8-btn-danger-solid:hover {
  background: #B91C1C;
}

.v8-btn-ghost {
  background: transparent;
  border-color: transparent;
  color: var(--text-secondary);
}

.v8-btn-ghost:hover {
  background: var(--bg-subtle);
  color: var(--text-primary);
}

.v8-btn-sm {
  padding: 4px 10px;
  min-height: 28px;
  font-size: 12px;
}

.v8-btn-icon {
  padding: 6px;
  min-width: 34px;
  min-height: 34px;
}

/* Badges */
.v8-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 2px 8px;
  font-size: 11.5px;
  font-weight: 600;
  border-radius: 999px;
  border: 1px solid transparent;
  white-space: nowrap;
}

.v8-badge-success {
  background: var(--success-soft);
  color: var(--success);
}

.v8-badge-warning {
  background: var(--warning-soft);
  color: var(--warning);
}

.v8-badge-error {
  background: var(--error-soft);
  color: var(--error);
}

.v8-badge-info {
  background: var(--secondary-blue-soft);
  color: var(--secondary-blue);
}

.v8-badge-neutral {
  background: var(--bg-subtle);
  color: var(--text-secondary);
  border-color: var(--border);
}

/* Tables */
.v8-table-wrap {
  width: 100%;
  overflow-x: auto;
}

.v8-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

.v8-table th {
  text-align: left;
  font-size: 11.5px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-secondary);
  background: var(--bg-subtle);
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  white-space: nowrap;
}

.v8-table td {
  padding: 11px 14px;
  border-bottom: 1px solid var(--border);
  color: var(--text-primary);
  vertical-align: middle;
}

.v8-table tbody tr:last-child td {
  border-bottom: none;
}

.v8-table tbody tr:hover {
  background: var(--bg-subtle);
}

/* Forms */
.v8-field {
  margin-bottom: 14px;
}

.v8-label {
  display: block;
  font-size: 12.5px;
  font-weight: 600;
  color: var(--text-primary);
  margin-bottom: 5px;
}

.v8-input, .v8-select, .v8-textarea {
  width: 100%;
  padding: 8px 11px;
  font-size: 13.5px;
  background: var(--bg-surface);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  color: var(--text-primary);
  transition: border-color 0.12s ease, box-shadow 0.12s ease;
}

.v8-input:focus, .v8-select:focus, .v8-textarea:focus {
  outline: none;
  border-color: var(--brand-indigo);
  box-shadow: 0 0 0 3px var(--brand-indigo-soft);
}

.v8-textarea-code {
  font-family: var(--font-mono);
  font-size: 12.5px;
  line-height: 1.55;
  background: var(--bg-code);
  color: var(--text-code);
  border-color: var(--border);
  tab-size: 2;
}

.v8-mono {
  font-family: var(--font-mono);
  font-size: 12.5px;
}

/* Tabs */
.v8-tabs {
  display: flex;
  align-items: center;
  gap: 4px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 18px;
  overflow-x: auto;
}

.v8-tab {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 9px 14px;
  font-size: 13px;
  font-weight: 500;
  color: var(--text-secondary);
  background: transparent;
  border: none;
  border-bottom: 2px solid transparent;
  cursor: pointer;
  white-space: nowrap;
}

.v8-tab:hover {
  color: var(--text-primary);
}

.v8-tab.active {
  color: var(--brand-indigo);
  border-bottom-color: var(--brand-indigo);
  font-weight: 600;
}

.v8-tab.disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

/* Alerts & Empty States */
.v8-alert {
  padding: 10px 14px;
  border-radius: var(--radius-sm);
  font-size: 13px;
  border: 1px solid transparent;
  display: flex;
  align-items: center;
  gap: 8px;
}

.v8-alert-error {
  background: var(--error-soft);
  border-color: rgba(220, 38, 38, 0.3);
  color: var(--error);
}

.v8-alert-success {
  background: var(--success-soft);
  border-color: rgba(22, 163, 74, 0.3);
  color: var(--success);
}

.v8-alert-info {
  background: var(--secondary-blue-soft);
  border-color: rgba(37, 99, 235, 0.3);
  color: var(--secondary-blue);
}

.v8-empty {
  text-align: center;
  padding: 40px 20px;
  color: var(--text-secondary);
}

.v8-empty-title {
  font-size: 14px;
  font-weight: 600;
  color: var(--text-primary);
  margin: 8px 0 4px;
}

/* Code Editor with Line Numbers */
.v8-editor-wrap {
  display: flex;
  background: var(--bg-code);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  overflow: hidden;
}

.v8-editor-gutter {
  padding: 12px 10px;
  text-align: right;
  font-family: var(--font-mono);
  font-size: 12.5px;
  line-height: 1.55;
  color: #64748B;
  background: rgba(15, 23, 42, 0.55);
  border-right: 1px solid #1E293B;
  user-select: none;
  min-width: 44px;
  overflow: hidden;
}

.v8-editor-textarea {
  flex: 1;
  border: none;
  background: transparent;
  color: var(--text-code);
  font-family: var(--font-mono);
  font-size: 12.5px;
  line-height: 1.55;
  padding: 12px 14px;
  resize: vertical;
  min-height: 420px;
  outline: none;
  white-space: pre;
  overflow-x: auto;
}

/* Toast */
.v8-toast-container {
  position: fixed;
  bottom: 20px;
  right: 20px;
  z-index: 100;
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.v8-toast {
  background: var(--dark-navy);
  color: #FFFFFF;
  padding: 10px 14px;
  border-radius: var(--radius-sm);
  font-size: 13px;
  box-shadow: var(--shadow-md);
  border: 1px solid rgba(255, 255, 255, 0.12);
  display: flex;
  align-items: center;
  gap: 8px;
  max-width: 360px;
}

/* Backdrop for mobile sidebar */
.v8-backdrop {
  display: none;
  position: fixed;
  inset: 0;
  background: rgba(15, 23, 42, 0.5);
  z-index: 35;
}

/* Utility */
.flex { display: flex; }
.items-center { align-items: center; }
.justify-between { justify-content: space-between; }
.gap-2 { gap: 8px; }
.gap-3 { gap: 12px; }
.gap-4 { gap: 16px; }
.flex-wrap { flex-wrap: wrap; }
.text-right { text-align: right; }
.text-muted { color: var(--text-secondary); }
.text-sm { font-size: 12.5px; }
.text-xs { font-size: 11.5px; }
.mt-2 { margin-top: 8px; }
.mt-3 { margin-top: 12px; }
.mt-4 { margin-top: 16px; }
.mb-3 { margin-bottom: 12px; }
.mb-4 { margin-bottom: 16px; }
.mb-5 { margin-bottom: 20px; }

/* Responsive */
@media (max-width: 1024px) {
  .v8-grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .v8-grid-3 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

@media (max-width: 768px) {
  .v8-sidebar {
    transform: translateX(-100%);
  }
  .v8-main {
    margin-left: 0;
  }
  body.mobile-nav-open .v8-sidebar {
    transform: translateX(0);
  }
  body.mobile-nav-open .v8-backdrop {
    display: block;
  }
  .v8-content {
    padding: 16px;
  }
  .v8-grid-4, .v8-grid-3, .v8-grid-2 {
    grid-template-columns: 1fr;
  }
}
`;
