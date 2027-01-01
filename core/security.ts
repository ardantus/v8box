import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// ============================================================================
// 1. PASSWORD HASHING (Salted scrypt + constant-time compare)
// ============================================================================

export function hashPassword(password: string, salt?: string): string {
  const usedSalt = salt || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, usedSalt, 64, { N: 16384, r: 8, p: 1 });
  return `scrypt$${usedSalt}$${derived.toString("hex")}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") {
    return false;
  }
  const [, salt, expectedHex] = parts;
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  const expected = Buffer.from(expectedHex, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

// ============================================================================
// 2. SERVER-SIDE SESSION STORE (256-bit random tokens, expiry & revocation)
// ============================================================================

export interface SessionRecord {
  id: string;
  subject: string;
  createdAt: number;
  expiresAt: number;
  csrfToken: string;
}

export class SessionStore {
  private sessions = new Map<string, SessionRecord>();
  private ttlMs: number;
  private filePath?: string;

  constructor(options?: { ttlMs?: number; filePath?: string }) {
    this.ttlMs = options?.ttlMs ?? 24 * 60 * 60 * 1000;
    this.filePath = options?.filePath;
    this.load();
  }

  private load(): void {
    if (!this.filePath || !fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as SessionRecord[];
      const now = Date.now();
      for (const s of raw) {
        if (s && s.id && s.expiresAt > now) {
          this.sessions.set(s.id, s);
        }
      }
    } catch {
      // Ignore corrupted session file on startup
    }
  }

  private save(): void {
    if (!this.filePath) return;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const data = JSON.stringify(Array.from(this.sessions.values()), null, 2);
    fs.writeFileSync(this.filePath, data, "utf8");
  }

  create(subject = "admin"): SessionRecord {
    const now = Date.now();
    const record: SessionRecord = {
      id: crypto.randomBytes(32).toString("hex"),
      subject,
      createdAt: now,
      expiresAt: now + this.ttlMs,
      csrfToken: crypto.randomBytes(24).toString("hex"),
    };
    this.sessions.set(record.id, record);
    this.save();
    return record;
  }

  validate(sessionId: string | undefined): SessionRecord | null {
    if (!sessionId) return null;
    const record = this.sessions.get(sessionId);
    if (!record) return null;
    if (Date.now() > record.expiresAt) {
      this.sessions.delete(sessionId);
      this.save();
      return null;
    }
    return record;
  }

  revoke(sessionId: string | undefined): boolean {
    if (!sessionId) return false;
    const deleted = this.sessions.delete(sessionId);
    if (deleted) this.save();
    return deleted;
  }

  revokeAll(): void {
    this.sessions.clear();
    this.save();
  }
}

// ============================================================================
// 3. LOGIN RATE LIMITER (Sliding Window per IP)
// ============================================================================

export class LoginRateLimiter {
  private attempts = new Map<string, number[]>();
  private maxAttempts: number;
  private windowMs: number;

  constructor(maxAttempts = 5, windowMs = 15 * 60 * 1000) {
    this.maxAttempts = maxAttempts;
    this.windowMs = windowMs;
  }

  check(key: string): { allowed: boolean; remaining: number; retryAfterSec: number } {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const list = (this.attempts.get(key) || []).filter((ts) => ts > cutoff);
    this.attempts.set(key, list);

    if (list.length >= this.maxAttempts) {
      const oldest = list[0];
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
      return { allowed: false, remaining: 0, retryAfterSec };
    }
    return { allowed: true, remaining: this.maxAttempts - list.length, retryAfterSec: 0 };
  }

  recordFailure(key: string): void {
    const now = Date.now();
    const cutoff = now - this.windowMs;
    const list = (this.attempts.get(key) || []).filter((ts) => ts > cutoff);
    list.push(now);
    this.attempts.set(key, list);
  }

  reset(key: string): void {
    this.attempts.delete(key);
  }
}

// ============================================================================
// 4. SCOPED API TOKENS (SHA-256 hashed at rest, rotation & revocation)
// ============================================================================

export interface ApiTokenRecord {
  id: string;
  name: string;
  tokenHash: string;
  prefix: string;
  scopes: string[];
  projectId?: string;
  createdAt: string;
  expiresAt?: string;
  revokedAt?: string;
}

export class ApiTokenStore {
  private tokens = new Map<string, ApiTokenRecord>();
  private filePath?: string;

  constructor(filePath?: string) {
    this.filePath = filePath;
    this.load();
  }

  private hashToken(rawToken: string): string {
    return crypto.createHash("sha256").update(rawToken).digest("hex");
  }

  private load(): void {
    if (!this.filePath || !fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as ApiTokenRecord[];
      for (const t of raw) {
        if (t && t.id) this.tokens.set(t.id, t);
      }
    } catch {
      // Ignore corrupted token file
    }
  }

  private save(): void {
    if (!this.filePath) return;
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.tokens.values()), null, 2), "utf8");
  }

  create(params: { name: string; scopes: string[]; projectId?: string; ttlDays?: number }): {
    record: ApiTokenRecord;
    plaintextToken: string;
  } {
    const rawSecret = `v8b_${crypto.randomBytes(24).toString("hex")}`;
    const now = new Date();
    const expiresAt = params.ttlDays
      ? new Date(now.getTime() + params.ttlDays * 86400 * 1000).toISOString()
      : undefined;

    const record: ApiTokenRecord = {
      id: crypto.randomUUID(),
      name: params.name.trim(),
      tokenHash: this.hashToken(rawSecret),
      prefix: rawSecret.slice(0, 10),
      scopes: [...new Set(params.scopes)],
      projectId: params.projectId,
      createdAt: now.toISOString(),
      expiresAt,
    };

    this.tokens.set(record.id, record);
    this.save();
    return { record, plaintextToken: rawSecret };
  }

  verify(rawToken: string, requiredScope?: string, projectId?: string): ApiTokenRecord | null {
    if (!rawToken || !rawToken.startsWith("v8b_")) return null;
    const hash = this.hashToken(rawToken);
    const now = Date.now();

    for (const record of this.tokens.values()) {
      if (record.revokedAt) continue;
      if (record.expiresAt && new Date(record.expiresAt).getTime() <= now) continue;

      const a = Buffer.from(record.tokenHash, "hex");
      const b = Buffer.from(hash, "hex");
      if (a.length === b.length && crypto.timingSafeEqual(a, b)) {
        if (projectId && record.projectId && record.projectId !== projectId) {
          return null;
        }
        if (requiredScope && !record.scopes.includes("admin:*") && !record.scopes.includes(requiredScope)) {
          return null;
        }
        return record;
      }
    }
    return null;
  }

  revoke(id: string): boolean {
    const record = this.tokens.get(id);
    if (!record) return false;
    record.revokedAt = new Date().toISOString();
    this.save();
    return true;
  }

  list(): Omit<ApiTokenRecord, "tokenHash">[] {
    return Array.from(this.tokens.values()).map(({ tokenHash: _hidden, ...safe }) => safe);
  }

  delete(id: string): boolean {
    const deleted = this.tokens.delete(id);
    if (deleted) this.save();
    return deleted;
  }
}

// ============================================================================
// 5. SECRET REDACTION & AUDIT LOGGING
// ============================================================================

const SECRET_PATTERNS = [
  /(v8b_[a-f0-9]{16,})/gi,
  /(Bearer\s+)[A-Za-z0-9._-]+/gi,
  /(password["']?\s*[:=]\s*["']?)[^"',\s}]+/gi,
  /(secret["']?\s*[:=]\s*["']?)[^"',\s}]+/gi,
  /(token["']?\s*[:=]\s*["']?)[^"',\s}]+/gi,
];

export function redactSecrets(input: string): string {
  let out = input;
  for (const regex of SECRET_PATTERNS) {
    out = out.replace(regex, "$1[REDACTED]");
  }
  return out;
}

export interface AuditEvent {
  timestamp: string;
  actor: string;
  action: string;
  resource: string;
  status: "success" | "denied" | "error";
  ip?: string;
  detail?: string;
}

export class AuditLogger {
  private filePath: string;

  constructor(filePath = "./logs/audit.jsonl") {
    this.filePath = filePath;
  }

  record(event: Omit<AuditEvent, "timestamp">): AuditEvent {
    const entry: AuditEvent = {
      timestamp: new Date().toISOString(),
      ...event,
      detail: event.detail ? redactSecrets(event.detail) : undefined,
    };
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.appendFileSync(this.filePath, JSON.stringify(entry) + "\n", "utf8");
    return entry;
  }

  recent(limit = 50): AuditEvent[] {
    if (!fs.existsSync(this.filePath)) return [];
    const lines = fs.readFileSync(this.filePath, "utf8").split("\n").filter(Boolean);
    return lines.slice(-limit).map((l) => JSON.parse(l) as AuditEvent);
  }

  clear(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, "", "utf8");
  }
}

// ============================================================================
// 6. SAFE ZIP VALIDATION & GIT WEBHOOK HMAC VERIFICATION
// ============================================================================

export interface ZipEntryMeta {
  name: string;
  size: number;
  dir?: boolean;
}

export function validateZipEntries(
  entries: ZipEntryMeta[],
  limits: { maxFiles?: number; maxTotalBytes?: number } = {},
): { ok: true } | { ok: false; error: string } {
  const maxFiles = limits.maxFiles ?? 1000;
  const maxTotalBytes = limits.maxTotalBytes ?? 100 * 1024 * 1024; // 100 MB

  let fileCount = 0;
  let totalBytes = 0;

  for (const entry of entries) {
    if (entry.dir) continue;
    fileCount++;
    if (fileCount > maxFiles) {
      return { ok: false, error: `ZIP exceeds maximum file count (${maxFiles})` };
    }

    if (entry.name.includes("\0") || entry.name.startsWith("/") || entry.name.startsWith("\\")) {
      return { ok: false, error: `Unsafe ZIP entry path: ${entry.name}` };
    }

    const normalized = path.posix.normalize(entry.name.replaceAll("\\", "/"));
    if (normalized === ".." || normalized.startsWith("../") || normalized.includes("/../")) {
      return { ok: false, error: `Path traversal detected in ZIP entry: ${entry.name}` };
    }

    totalBytes += Math.max(0, entry.size);
    if (totalBytes > maxTotalBytes) {
      return { ok: false, error: `ZIP exceeds maximum uncompressed size (${maxTotalBytes} bytes)` };
    }
  }

  return { ok: true };
}

export function verifyGitWebhookSignature(
  rawBody: string,
  signatureHeader: string | undefined,
  secret: string,
): boolean {
  if (!secret || !signatureHeader || !signatureHeader.startsWith("sha256=")) {
    return false;
  }
  const expected = "sha256=" + crypto.createHmac("sha256", secret).update(rawBody).digest("hex");
  const a = Buffer.from(signatureHeader, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
