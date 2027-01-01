import dns from "node:dns/promises";
import net from "node:net";

export interface EgressPolicy {
  allowPrivate?: boolean;
  allowedHosts?: string[];
  allowedPorts?: number[];
  maxRedirects?: number;
  timeoutMs?: number;
}

export interface EgressCheckResult {
  allowed: boolean;
  reason?: string;
  canonicalUrl?: string;
  resolvedIps?: string[];
}

/**
 * Checks whether an IPv4 or IPv6 address is loopback, private, link-local,
 * cloud metadata (169.254.169.254), or unspecified.
 */
export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  // Handle IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip.startsWith("::ffff:")) {
    const mapped = ip.slice(7);
    if (net.isIPv4(mapped)) return isPrivateOrReservedIp(mapped);
    // Hex form ::ffff:7f00:0001
    const hexParts = mapped.split(":");
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIp(ipv4);
      }
    }
    return true;
  }

  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local & cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 192 && b === 0 && parts[2] === 0) return true; // 192.0.0.0/24
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  if (net.isIPv6(ip)) {
    if (ip === "::" || ip === "::1") return true;
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // fc00::/7 ULA
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) return true; // fe80::/10 link-local
    if (ip.startsWith("ff")) return true; // multicast
    return false;
  }

  return true; // Fail closed on unparseable IP
}

function hostMatchesAllowlist(hostname: string, allowlist: string[]): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  for (const pattern of allowlist) {
    const p = pattern.trim().toLowerCase().replace(/^\[|\]$/g, "");
    if (!p) continue;
    if (p === h) return true;
    if (p.startsWith("*.") && h.endsWith(p.slice(1)) && h.length > p.length - 1) return true;
  }
  return false;
}

/**
 * Validates a target URL against the egress policy, including URL canonicalization,
 * scheme/port checks, IP literal checks, and DNS resolution (anti-rebinding).
 */
export async function checkEgressUrl(rawUrl: string, policy: EgressPolicy = {}): Promise<EgressCheckResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: "Invalid URL" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { allowed: false, reason: `Disallowed protocol: ${parsed.protocol}` };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: "Embedded credentials in URL are not allowed" };
  }

  const port = parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  const allowedPorts = policy.allowedPorts ?? [80, 443];
  if (!allowedPorts.includes(port)) {
    return { allowed: false, reason: `Port ${port} is not in allowed ports` };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (!hostname) {
    return { allowed: false, reason: "Missing hostname" };
  }

  const explicitlyAllowed = policy.allowedHosts && policy.allowedHosts.length > 0
    ? hostMatchesAllowlist(hostname, policy.allowedHosts)
    : false;

  if (policy.allowedHosts && policy.allowedHosts.length > 0 && !explicitlyAllowed) {
    return { allowed: false, reason: `Host ${hostname} is not in egress allowlist` };
  }

  // Direct IP literal
  if (net.isIP(hostname)) {
    if (isPrivateOrReservedIp(hostname) && !policy.allowPrivate && !explicitlyAllowed) {
      return { allowed: false, reason: `Private or reserved IP blocked: ${hostname}` };
    }
    return { allowed: true, canonicalUrl: parsed.toString(), resolvedIps: [hostname] };
  }

  // Block localhost names unless explicitly allowed
  if ((hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local") || hostname.endsWith(".internal")) && !policy.allowPrivate && !explicitlyAllowed) {
    return { allowed: false, reason: `Internal hostname blocked: ${hostname}` };
  }

  // DNS resolution check (anti-rebinding)
  let records: { address: string; family: number }[];
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch {
    return { allowed: false, reason: `DNS resolution failed for ${hostname}` };
  }

  if (!records.length) {
    return { allowed: false, reason: `No DNS records for ${hostname}` };
  }

  const ips = records.map((r) => r.address);
  if (!policy.allowPrivate && !explicitlyAllowed) {
    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        return { allowed: false, reason: `DNS resolved to private/reserved IP ${ip}` };
      }
    }
  }

  return { allowed: true, canonicalUrl: parsed.toString(), resolvedIps: ips };
}

/**
 * Performs an HTTP fetch while enforcing the egress policy on the initial URL
 * and every redirect hop (fail-closed).
 */
export async function safeFetch(
  rawUrl: string,
  init: RequestInit = {},
  policy: EgressPolicy = {},
): Promise<Response> {
  const maxRedirects = policy.maxRedirects ?? 5;
  const timeoutMs = policy.timeoutMs ?? 15_000;
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = await checkEgressUrl(currentUrl, policy);
    if (!check.allowed) {
      throw new Error(`Egress denied: ${check.reason}`);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const signal = init.signal
      ? AbortSignal.any([init.signal, controller.signal])
      : controller.signal;

    try {
      const resp = await fetch(check.canonicalUrl!, {
        ...init,
        redirect: "manual",
        signal,
      });

      if (resp.status >= 300 && resp.status < 400) {
        const location = resp.headers.get("location");
        if (!location) return resp;
        currentUrl = new URL(location, check.canonicalUrl!).toString();
        continue;
      }
      return resp;
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error(`Egress denied: exceeded maximum redirects (${maxRedirects})`);
}
