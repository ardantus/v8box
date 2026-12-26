import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import {
  hashPassword,
  verifyPassword,
  SessionStore,
  LoginRateLimiter,
  ApiTokenStore,
  AuditLogger,
  redactSecrets,
  validateZipEntries,
  verifyGitWebhookSignature,
} from "../core/security.ts";

test("M01: scrypt password hashing and constant-time verification", () => {
  const hash = hashPassword("s3cr3t-pass!");
  assert.ok(hash.startsWith("scrypt$"));
  assert.equal(verifyPassword("s3cr3t-pass!", hash), true);
  assert.equal(verifyPassword("wrong-pass", hash), false);
  assert.equal(verifyPassword("s3cr3t-pass!", "invalid-format"), false);
});

test("M01: server-side sessions persist across reload and support expiry & revocation", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-sec-"));
  const sessionFile = path.join(tmpDir, "sessions.json");

  const store1 = new SessionStore({ ttlMs: 60_000, filePath: sessionFile });
  const created = store1.create("admin");
  assert.equal(created.id.length, 64);
  assert.ok(store1.validate(created.id));
  assert.equal(store1.validate("authenticated"), null); // legacy fixed cookie rejected

  // Reload from disk
  const store2 = new SessionStore({ ttlMs: 60_000, filePath: sessionFile });
  assert.ok(store2.validate(created.id));

  // Revoke
  assert.equal(store2.revoke(created.id), true);
  assert.equal(store2.validate(created.id), null);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M01: login rate limiter blocks after maxAttempts and resets on success", () => {
  const limiter = new LoginRateLimiter(3, 60_000);
  assert.equal(limiter.check("10.0.0.1").allowed, true);
  limiter.recordFailure("10.0.0.1");
  limiter.recordFailure("10.0.0.1");
  limiter.recordFailure("10.0.0.1");
  assert.equal(limiter.check("10.0.0.1").allowed, false);
  limiter.reset("10.0.0.1");
  assert.equal(limiter.check("10.0.0.1").allowed, true);
});

test("M01: scoped API tokens enforce scopes, project isolation, and revocation", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-tok-"));
  const tokFile = path.join(tmpDir, "tokens.json");
  const store = new ApiTokenStore(tokFile);

  const { record, plaintextToken } = store.create({
    name: "ci-deploy",
    scopes: ["pages:write"],
    projectId: "proj-1",
    ttlDays: 7,
  });

  assert.ok(plaintextToken.startsWith("v8b_"));
  assert.ok(store.verify(plaintextToken, "pages:write", "proj-1"));
  assert.equal(store.verify(plaintextToken, "db:write", "proj-1"), null);
  assert.equal(store.verify(plaintextToken, "pages:write", "proj-2"), null);

  assert.equal(store.revoke(record.id), true);
  assert.equal(store.verify(plaintextToken, "pages:write", "proj-1"), null);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M01: audit logger redacts secrets", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-aud-"));
  const logFile = path.join(tmpDir, "audit.jsonl");
  const logger = new AuditLogger(logFile);

  logger.record({
    actor: "admin",
    action: "test",
    resource: "demo",
    status: "success",
    detail: "Using Bearer supersecret123 and password=my-pass",
  });

  const events = logger.recent(5);
  assert.equal(events.length, 1);
  assert.ok(!events[0].detail?.includes("supersecret123"));
  assert.ok(!events[0].detail?.includes("my-pass"));
  assert.ok(redactSecrets("token=abc123").includes("[REDACTED]"));

  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M01: safe ZIP entry validation blocks path traversal, file count, and size abuse", () => {
  assert.equal(validateZipEntries([{ name: "index.html", size: 120 }]).ok, true);
  assert.equal(validateZipEntries([{ name: "../etc/passwd", size: 10 }]).ok, false);
  assert.equal(validateZipEntries([{ name: "/abs/path.txt", size: 10 }]).ok, false);
  assert.equal(
    validateZipEntries([{ name: "a.txt", size: 50 }, { name: "b.txt", size: 60 }], { maxTotalBytes: 100 }).ok,
    false,
  );
  assert.equal(
    validateZipEntries([{ name: "a.txt", size: 1 }, { name: "b.txt", size: 1 }], { maxFiles: 1 }).ok,
    false,
  );
});

test("M01: Git webhook HMAC-SHA256 verification", () => {
  const body = JSON.stringify({ repository: { url: "https://github.com/ardantus/v8box" } });
  const secret = "webhook-secret-123";
  const sig = "sha256=" + crypto.createHmac("sha256", secret).update(body).digest("hex");
  assert.equal(verifyGitWebhookSignature(body, sig, secret), true);
  assert.equal(verifyGitWebhookSignature(body, "sha256=deadbeef", secret), false);
  assert.equal(verifyGitWebhookSignature(body, undefined, secret), false);
});
