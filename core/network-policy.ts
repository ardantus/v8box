import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

export type PolicyAction = "allow" | "deny" | "log_only";

export interface NetworkRule {
  id: string;
  priority: number;
  action: PolicyAction;
  cidr?: string;
  host?: string;
  pathPrefix?: string;
  method?: string;
  projectId?: string;
  reason: string;
  expiresAt?: string;
  createdAt: string;
}

export interface RateLimitRule {
  id: string;
  pathPrefix: string;
  limit: number;
  windowMs: number;
  projectId?: string;
  host?: string;
  worker?: string;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  ruleId: string;
  action: PolicyAction | "rate_limited";
  clientIp: string;
  method: string;
  path: string;
  host?: string;
  projectId?: string;
  reason: string;
}

export function validateCidr(cidr: string): boolean {
  const trimmed = cidr.trim();
  if (!trimmed) return false;
  const parts = trimmed.split("/");
  if (parts.length > 2) return false;
  const ip = normalizeIp(parts[0]);
  if (net.isIPv4(ip)) {
    if (parts.length === 1) return true;
    const bits = Number(parts[1]);
    return Number.isInteger(bits) && bits >= 0 && bits <= 32;
  }
  if (net.isIPv6(ip)) {
    if (parts.length === 1) return true;
    const bits = Number(parts[1]);
    return Number.isInteger(bits) && bits >= 0 && bits <= 128;
  }
  return false;
}

export function normalizeIp(raw: string): string {
  const s = raw.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (s.startsWith("::ffff:")) {
    const v4 = s.slice(7);
    if (net.isIPv4(v4)) return v4;
  }
  return s;
}

function ipv4ToBigInt(ip: string): bigint | null {
  if (!net.isIPv4(ip)) return null;
  const parts = ip.split(".").map(Number);
  return (BigInt(parts[0]) << 24n) | (BigInt(parts[1]) << 16n) | (BigInt(parts[2]) << 8n) | BigInt(parts[3]);
}

function ipv6ToBigInt(ip: string): bigint | null {
  if (!net.isIPv6(ip)) return null;
  const [left, right] = ip.split("::");
  const leftParts = left ? left.split(":").filter(Boolean) : [];
  const rightParts = right !== undefined ? right.split(":").filter(Boolean) : [];
  const missing = 8 - leftParts.length - rightParts.length;
  if (missing < 0) return null;
  const full = [...leftParts, ...Array(missing).fill("0"), ...rightParts];
  if (full.length !== 8) return null;
  let val = 0n;
  for (const part of full) {
    val = (val << 16n) | BigInt(parseInt(part, 16));
  }
  return val;
}

export function ipMatchesCidr(rawIp: string, cidr: string): boolean {
  const ip = normalizeIp(rawIp);
  const [rawNet, rawBits] = cidr.trim().split("/");
  const netIp = normalizeIp(rawNet);

  if (net.isIPv4(ip) && net.isIPv4(netIp)) {
    const bits = rawBits === undefined ? 32 : Number(rawBits);
    if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
    const ipVal = ipv4ToBigInt(ip)!;
    const netVal = ipv4ToBigInt(netIp)!;
    const mask = bits === 0 ? 0n : (~0n << BigInt(32 - bits)) & 0xffffffffn;
    return (ipVal & mask) === (netVal & mask);
  }

  if (net.isIPv6(ip) && net.isIPv6(netIp)) {
    const bits = rawBits === undefined ? 128 : Number(rawBits);
    if (!Number.isInteger(bits) || bits < 0 || bits > 128) return false;
    const ipVal = ipv6ToBigInt(ip);
    const netVal = ipv6ToBigInt(netIp);
    if (ipVal === null || netVal === null) return false;
    const fullMask = (1n << 128n) - 1n;
    const mask = bits === 0 ? 0n : (fullMask << BigInt(128 - bits)) & fullMask;
    return (ipVal & mask) === (netVal & mask);
  }

  return false;
}

/**
 * Extracts accurate client IP. Only trusts X-Forwarded-For / CF-Connecting-IP
 * when the direct peer IP matches an explicitly configured trusted proxy CIDR.
 */
export function extractClientIp(
  peerIp: string,
  headers: Headers | Record<string, string | undefined>,
  trustedProxyCidrs: string[] = [],
): string {
  const direct = normalizeIp(peerIp || "127.0.0.1");
  const isTrustedProxy = trustedProxyCidrs.some((cidr) => ipMatchesCidr(direct, cidr));
  if (!isTrustedProxy) return direct;

  const get = (k: string): string | undefined =>
    headers instanceof Headers ? headers.get(k) ?? undefined : headers[k] ?? headers[k.toLowerCase()];

  const cfIp = get("cf-connecting-ip");
  if (cfIp && net.isIP(normalizeIp(cfIp))) return normalizeIp(cfIp);

  const xff = get("x-forwarded-for");
  if (xff) {
    const chain = xff.split(",").map((s) => normalizeIp(s)).filter((s) => net.isIP(s) !== 0);
    // Walk right-to-left skipping trusted proxies
    for (let i = chain.length - 1; i >= 0; i--) {
      if (!trustedProxyCidrs.some((cidr) => ipMatchesCidr(chain[i], cidr))) {
        return chain[i];
      }
    }
    if (chain.length > 0) return chain[0];
  }

  return direct;
}

/**
 * M04: Local Network Policy Engine, IP/CIDR Allow/Deny/TTL, Per-Route Rate Limiter & Security Events.
 */
export class NetworkPolicyEngine {
  private rules: NetworkRule[] = [];
  private rateLimits: RateLimitRule[] = [];
  private events: SecurityEvent[] = [];
  private history: NetworkRule[][] = [];
  private buckets = new Map<string, { count: number; resetAt: number }>();
  private filePath: string;
  private maxBuckets = 10_000;

  constructor(filePath = "./storage/network-policy.json") {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const data = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      this.rules = Array.isArray(data.rules) ? data.rules : [];
      this.rateLimits = Array.isArray(data.rateLimits) ? data.rateLimits : [];
      this.events = Array.isArray(data.events) ? data.events : [];
    } catch {
      this.rules = [];
      this.rateLimits = [];
      this.events = [];
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(
      this.filePath + ".tmp",
      JSON.stringify({ rules: this.rules, rateLimits: this.rateLimits, events: this.events.slice(-1000) }, null, 2),
      "utf8",
    );
    fs.renameSync(this.filePath + ".tmp", this.filePath);
  }

  addRule(input: Omit<NetworkRule, "id" | "createdAt">): NetworkRule {
    if (!["allow", "deny", "log_only"].includes(input.action)) {
      throw new Error(`Invalid policy action: ${input.action}`);
    }
    if (!Number.isFinite(input.priority)) {
      throw new Error("Rule priority must be a finite number");
    }
    if (input.cidr !== undefined && input.cidr !== "" && !validateCidr(input.cidr)) {
      throw new Error(`Invalid IP/CIDR: ${input.cidr}`);
    }
    if (input.expiresAt !== undefined && input.expiresAt !== "" && Number.isNaN(Date.parse(input.expiresAt))) {
      throw new Error(`Invalid expiresAt timestamp: ${input.expiresAt}`);
    }
    this.history.push(this.rules.map((r) => ({ ...r })));
    const rule: NetworkRule = {
      ...input,
      id: crypto.randomUUID(),
      createdAt: new Date().toISOString(),
    };
    this.rules.push(rule);
    this.rules.sort((a, b) => a.priority - b.priority);
    this.save();
    return rule;
  }

  removeRule(id: string): boolean {
    const idx = this.rules.findIndex((r) => r.id === id);
    if (idx === -1) return false;
    this.history.push(this.rules.map((r) => ({ ...r })));
    this.rules.splice(idx, 1);
    this.save();
    return true;
  }

  rollbackRules(): boolean {
    const prev = this.history.pop();
    if (!prev) return false;
    this.rules = prev;
    this.save();
    return true;
  }

  listRules(): NetworkRule[] {
    return this.rules.slice();
  }

  listRateLimits(): RateLimitRule[] {
    return this.rateLimits.slice();
  }

  addRateLimit(input: Omit<RateLimitRule, "id">): RateLimitRule {
    if (!Number.isFinite(input.limit) || input.limit < 1) throw new Error("Rate limit must be >= 1");
    if (!Number.isFinite(input.windowMs) || input.windowMs < 1000) throw new Error("windowMs must be >= 1000");
    const rule: RateLimitRule = { ...input, id: crypto.randomUUID() };
    this.rateLimits.push(rule);
    this.save();
    return rule;
  }

  removeRateLimit(id: string): boolean {
    const idx = this.rateLimits.findIndex((r) => r.id === id);
    if (idx === -1) return false;
    this.rateLimits.splice(idx, 1);
    this.save();
    return true;
  }

  listEvents(limit = 100): SecurityEvent[] {
    return this.events.slice(-limit).reverse();
  }

  queryEvents(filters: {
    since?: string;
    until?: string;
    host?: string;
    projectId?: string;
    action?: string;
    clientIp?: string;
    limit?: number;
  } = {}): SecurityEvent[] {
    const sinceMs = filters.since ? Date.parse(filters.since) : NaN;
    const untilMs = filters.until ? Date.parse(filters.until) : NaN;
    const out: SecurityEvent[] = [];
    for (let i = this.events.length - 1; i >= 0; i--) {
      const ev = this.events[i];
      const ts = Date.parse(ev.timestamp);
      if (!Number.isNaN(sinceMs) && ts < sinceMs) continue;
      if (!Number.isNaN(untilMs) && ts > untilMs) continue;
      if (filters.host && (ev.host || "").toLowerCase() !== filters.host.toLowerCase()) continue;
      if (filters.projectId && ev.projectId !== filters.projectId) continue;
      if (filters.action && ev.action !== filters.action) continue;
      if (filters.clientIp && normalizeIp(ev.clientIp) !== normalizeIp(filters.clientIp)) continue;
      out.push(ev);
      if (out.length >= (filters.limit ?? 100)) break;
    }
    return out;
  }

  getSummary(nowMs = Date.now()): {
    totalRules: number;
    activeTemporaryBlocks: NetworkRule[];
    totalRateLimits: number;
    totalEvents: number;
    blockedRequests: number;
    rateLimitedRequests: number;
    topClientIps: Array<{ ip: string; count: number; blocked: number }>;
    wafStatus: { engine: string; status: "not_configured" | "enabled"; note: string };
  } {
    const ipStats = new Map<string, { count: number; blocked: number }>();
    let blockedRequests = 0;
    let rateLimitedRequests = 0;
    for (const ev of this.events) {
      const st = ipStats.get(ev.clientIp) || { count: 0, blocked: 0 };
      st.count++;
      if (ev.action === "deny") { blockedRequests++; st.blocked++; }
      if (ev.action === "rate_limited") { rateLimitedRequests++; st.blocked++; }
      ipStats.set(ev.clientIp, st);
    }
    const topClientIps = [...ipStats.entries()]
      .map(([ip, s]) => ({ ip, count: s.count, blocked: s.blocked }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 20);
    const activeTemporaryBlocks = this.rules.filter(
      (r) => r.action === "deny" && r.expiresAt && Date.parse(r.expiresAt) > nowMs,
    );
    const wafEngine = process.env.V8BOX_WAF_ENGINE || "";
    return {
      totalRules: this.rules.length,
      activeTemporaryBlocks,
      totalRateLimits: this.rateLimits.length,
      totalEvents: this.events.length,
      blockedRequests,
      rateLimitedRequests,
      topClientIps,
      wafStatus: wafEngine
        ? { engine: wafEngine, status: "enabled", note: `External WAF engine configured (${wafEngine})` }
        : { engine: "none", status: "not_configured", note: "Local network policy only; optional Coraza/OWASP CRS WAF is not configured." },
    };
  }

  private recordEvent(ev: Omit<SecurityEvent, "id" | "timestamp">): void {
    this.events.push({ id: crypto.randomUUID(), timestamp: new Date().toISOString(), ...ev });
    if (this.events.length > 1000) this.events.splice(0, this.events.length - 1000);
    this.save();
  }

  evaluate(req: {
    clientIp: string;
    method: string;
    path: string;
    host?: string;
    projectId?: string;
    worker?: string;
    nowMs?: number;
  }): { allowed: boolean; status?: number; retryAfter?: number; ruleId?: string; reason?: string } {
    const now = req.nowMs ?? Date.now();
    const ip = normalizeIp(req.clientIp);

    for (const rule of this.rules) {
      if (rule.expiresAt && Date.parse(rule.expiresAt) <= now) continue;
      if (rule.cidr && !ipMatchesCidr(ip, rule.cidr)) continue;
      if (rule.host && req.host && rule.host.toLowerCase() !== req.host.toLowerCase()) continue;
      if (rule.pathPrefix && !req.path.startsWith(rule.pathPrefix)) continue;
      if (rule.method && rule.method.toUpperCase() !== req.method.toUpperCase()) continue;
      if (rule.projectId && req.projectId && rule.projectId !== req.projectId) continue;

      if (rule.action === "log_only") {
        this.recordEvent({ ruleId: rule.id, action: "log_only", clientIp: ip, method: req.method, path: req.path, host: req.host, projectId: req.projectId, reason: rule.reason });
        continue;
      }
      if (rule.action === "deny") {
        this.recordEvent({ ruleId: rule.id, action: "deny", clientIp: ip, method: req.method, path: req.path, host: req.host, projectId: req.projectId, reason: rule.reason });
        return { allowed: false, status: 403, ruleId: rule.id, reason: rule.reason };
      }
      if (rule.action === "allow") {
        return { allowed: true, ruleId: rule.id, reason: rule.reason };
      }
    }

    // Per-route / per-domain / per-worker / per-project rate limiting
    for (const rl of this.rateLimits) {
      if (rl.pathPrefix && !req.path.startsWith(rl.pathPrefix)) continue;
      if (rl.projectId && req.projectId && rl.projectId !== req.projectId) continue;
      if (rl.host && req.host && rl.host.toLowerCase() !== req.host.toLowerCase()) continue;
      if (rl.worker && req.worker && rl.worker !== req.worker) continue;
      const key = `${rl.id}:${ip}`;
      if (this.buckets.size > this.maxBuckets) this.buckets.clear();
      const entry = this.buckets.get(key);
      if (!entry || entry.resetAt <= now) {
        this.buckets.set(key, { count: 1, resetAt: now + rl.windowMs });
      } else {
        entry.count++;
        if (entry.count > rl.limit) {
          const retryAfter = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
          this.recordEvent({
            ruleId: rl.id,
            action: "rate_limited",
            clientIp: ip,
            method: req.method,
            path: req.path,
            host: req.host,
            projectId: req.projectId,
            reason: `Rate limit exceeded (${rl.limit}/${rl.windowMs}ms)`,
          });
          return { allowed: false, status: 429, retryAfter, ruleId: rl.id, reason: "Rate limit exceeded" };
        }
      }
    }

    return { allowed: true };
  }
}
