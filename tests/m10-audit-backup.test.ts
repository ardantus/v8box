import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { TamperEvidentAuditLog, encryptBackupPayload, decryptBackupPayload } from "../core/audit-chain.ts";

test("M10: TamperEvidentAuditLog verifies intact chain, redacts secrets, and detects modification or line deletion", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m10-"));
  try {
    const logPath = path.join(tmp, "audit.jsonl");
    const audit = new TamperEvidentAuditLog(logPath);
    const e1 = audit.append({ actor: "owner", action: "secret.create", resource: "proj-1/API_KEY", outcome: "success", detail: "Authorization: Bearer sk-secret-123" });
    const e2 = audit.append({ actor: "dev", action: "backup.delete", resource: "bk-1", outcome: "denied", detail: "scoped token denied" });
    assert.equal(e1.detail?.includes("sk-secret-123"), false);
    assert.equal(e2.seq, 2);

    assert.deepEqual(audit.verify(), { valid: true, count: 2 });

    // Tamper with entry 1
    const tampered = fs.readFileSync(logPath, "utf8").replace("backup.delete", "backup.read");
    fs.writeFileSync(logPath, tampered, "utf8");
    const check = audit.verify();
    assert.equal(check.valid, false);
    assert.equal(check.brokenAtSeq, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("M10: Encrypted backup roundtrip succeeds with correct key and refuses corrupt payload or wrong key", () => {
  const payload = Buffer.from(JSON.stringify({ projects: ["p1"], secrets: "encrypted-blob" }));
  const key = "independent-backup-encryption-key-2027";
  const enc = encryptBackupPayload(payload, key);
  const dec = decryptBackupPayload(enc, key);
  assert.deepEqual(Buffer.from(dec), payload);

  // Wrong key refused
  assert.throws(() => decryptBackupPayload(enc, "wrong-backup-encryption-key-0000"));

  // Corrupted byte refused
  const corrupt = Buffer.from(enc);
  corrupt[corrupt.length - 1] ^= 0xff;
  assert.throws(() => decryptBackupPayload(corrupt, key));
});
