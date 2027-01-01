import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { redactSecrets } from "./security.ts";

export interface ChainedAuditEntry {
  seq: number;
  timestamp: string;
  actor: string;
  action: string;
  resource: string;
  outcome: "success" | "denied" | "error";
  detail?: string;
  prevHash: string;
  hash: string;
}

const GENESIS_HASH = "0".repeat(64);

function computeEntryHash(entry: Omit<ChainedAuditEntry, "hash">): string {
  const payload = JSON.stringify({
    seq: entry.seq,
    timestamp: entry.timestamp,
    actor: entry.actor,
    action: entry.action,
    resource: entry.resource,
    outcome: entry.outcome,
    detail: entry.detail ?? "",
    prevHash: entry.prevHash,
  });
  return crypto.createHash("sha256").update(payload).digest("hex");
}

/**
 * M10: Append-only, tamper-evident SHA-256 hash-chained audit log.
 * No ordinary clear() method; tampering or line deletion is detected by verify().
 */
export class TamperEvidentAuditLog {
  private filePath: string;

  constructor(filePath = "./logs/audit-chain.jsonl") {
    this.filePath = filePath;
  }

  private readAllRaw(): ChainedAuditEntry[] {
    if (!fs.existsSync(this.filePath)) return [];
    const lines = fs.readFileSync(this.filePath, "utf8").split("\n").filter(Boolean);
    return lines.map((l) => JSON.parse(l) as ChainedAuditEntry);
  }

  append(input: {
    actor: string;
    action: string;
    resource: string;
    outcome: "success" | "denied" | "error";
    detail?: string;
  }): ChainedAuditEntry {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const existing = this.readAllRaw();
    const last = existing[existing.length - 1];
    const base: Omit<ChainedAuditEntry, "hash"> = {
      seq: last ? last.seq + 1 : 1,
      timestamp: new Date().toISOString(),
      actor: input.actor,
      action: input.action,
      resource: input.resource,
      outcome: input.outcome,
      detail: input.detail ? redactSecrets(input.detail) : undefined,
      prevHash: last ? last.hash : GENESIS_HASH,
    };
    const entry: ChainedAuditEntry = { ...base, hash: computeEntryHash(base) };
    fs.appendFileSync(this.filePath, JSON.stringify(entry) + "\n", { encoding: "utf8", mode: 0o600 });
    return entry;
  }

  verify(): { valid: boolean; count: number; brokenAtSeq?: number; reason?: string } {
    if (!fs.existsSync(this.filePath)) return { valid: true, count: 0 };
    const lines = fs.readFileSync(this.filePath, "utf8").split("\n").filter(Boolean);
    let expectedPrev = GENESIS_HASH;
    let expectedSeq = 1;

    for (const line of lines) {
      let entry: ChainedAuditEntry;
      try {
        entry = JSON.parse(line) as ChainedAuditEntry;
      } catch {
        return { valid: false, count: expectedSeq - 1, brokenAtSeq: expectedSeq, reason: "Corrupt JSON line" };
      }
      if (entry.seq !== expectedSeq) {
        return { valid: false, count: lines.length, brokenAtSeq: expectedSeq, reason: `Sequence gap/mismatch: expected ${expectedSeq}, got ${entry.seq}` };
      }
      if (entry.prevHash !== expectedPrev) {
        return { valid: false, count: lines.length, brokenAtSeq: entry.seq, reason: "Previous hash mismatch (tampering or deletion detected)" };
      }
      const { hash, ...rest } = entry;
      const recomputed = computeEntryHash(rest);
      if (recomputed !== hash) {
        return { valid: false, count: lines.length, brokenAtSeq: entry.seq, reason: "Entry hash mismatch (content modified)" };
      }
      expectedPrev = hash;
      expectedSeq++;
    }
    return { valid: true, count: lines.length };
  }
}

/**
 * Encrypts a backup buffer using AES-256-GCM with an independent backup key.
 */
export function encryptBackupPayload(plaintext: Uint8Array, backupKey: string): Uint8Array {
  if (!backupKey || backupKey.length < 16) throw new Error("Backup encryption key must be at least 16 characters");
  const key = crypto.createHash("sha256").update(backupKey).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from("V8BK1"), iv, tag, enc]);
}

/**
 * Decrypts and authenticates a backup buffer; refuses corrupt data or wrong keys.
 */
export function decryptBackupPayload(encrypted: Uint8Array, backupKey: string): Uint8Array {
  const buf = Buffer.from(encrypted);
  if (buf.length < 5 + 12 + 16 || buf.subarray(0, 5).toString("ascii") !== "V8BK1") {
    throw new Error("Invalid or corrupt encrypted backup header");
  }
  const key = crypto.createHash("sha256").update(backupKey).digest();
  const iv = buf.subarray(5, 17);
  const tag = buf.subarray(17, 33);
  const ciphertext = buf.subarray(33);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}
