import type { ApiTokenRecord } from "./security.ts";

/** A private-edition control plane is owner-only until complete workspace isolation exists. */
export function canAccessControlPlane(role: string | undefined, active: boolean): boolean {
  return active && role === "owner";
}

/** Explicit route-to-scope mapping. Project-bound tokens never gain global access. */
export function tokenAllowsRoute(token: Pick<ApiTokenRecord, "scopes" | "projectId">, method: string, pathname: string): boolean {
  const read = method === "GET" || method === "HEAD";
  const project = pathname.match(/^\/admin\/api\/projects\/([^/]+)(?:\/resources)?$/);
  if (token.projectId && (!project || project[1] !== token.projectId)) return false;
  if (token.scopes.includes("admin:*")) return true;
  if (pathname === "/admin/api/projects" || project)
    return token.scopes.includes(read ? "projects:read" : "projects:write");
  if (pathname === "/admin/api/audit" || pathname === "/metrics")
    return read && token.scopes.includes("logs:read");
  return false;
}

export function requestHostname(host: string): string {
  return host.toLowerCase().replace(/:\d+$/, "");
}

/** Apex, www, and loopback use subdirectory routes; other hosts keep subdomain routing. */
export function isPathModeHost(host: string, domain: string): boolean {
  const hostname = requestHostname(host);
  const d = domain.toLowerCase();
  if (d === "localhost") return ["localhost", "admin.localhost", "127.0.0.1", "[::1]"].includes(hostname);
  return hostname === d || hostname === `www.${d}` || hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

export function isAllowedAdminHost(host: string, domain: string): boolean {
  const hostname = requestHostname(host);
  const d = domain.toLowerCase();
  if (isPathModeHost(hostname, d)) return true;
  return hostname === `admin.${d}`;
}

export function isSameOriginMutation(method: string, origin: string | undefined, host: string, fetchSite: string | undefined): boolean {
  if (["GET", "HEAD", "OPTIONS"].includes(method)) return true;
  if (fetchSite === "cross-site" || fetchSite === "same-site") return false;
  if (!origin) return true; // CLI and server clients, with valid auth; browsers send Origin or Fetch Metadata.
  try { const u = new URL(origin); return ["https:", "http:"].includes(u.protocol) && u.host.toLowerCase() === host.toLowerCase(); }
  catch { return false; }
}
