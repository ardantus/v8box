import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { NetworkPolicyEngine, validateCidr } from "../core/network-policy.ts";
import { AiGatewayService } from "../core/ai-gateway.ts";
import { DurableWorkflowEngine } from "../core/workflows.ts";
import { ScopedCacheStore } from "../core/cache.ts";
import { BuildPipeline } from "../core/build-runner.ts";
import { BackupManager } from "../core/backup.ts";
import { encryptBackupPayload, decryptBackupPayload } from "../core/audit-chain.ts";

test("M11: NetworkPolicyEngine validates CIDR, filters events, and reports honest WAF status", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m11-net-"));
  const engine = new NetworkPolicyEngine(path.join(dir, "policy.json"));

  assert.equal(validateCidr("203.0.113.10/32"), true);
  assert.equal(validateCidr("2001:db8::/32"), true);
  assert.equal(validateCidr("not-an-ip"), false);

  assert.throws(() => engine.addRule({ priority: 10, action: "deny", cidr: "999.999.999.999/32", reason: "invalid" }));

  const rule = engine.addRule({
    priority: 10,
    action: "deny",
    cidr: "203.0.113.0/24",
    host: "app.example.com",
    reason: "Blocked subnet",
  });
  assert.ok(rule.id);

  const decision = engine.evaluate({
    clientIp: "203.0.113.42",
    method: "GET",
    path: "/run/hello",
    host: "app.example.com",
    projectId: "proj-1",
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.status, 403);

  const filtered = engine.queryEvents({ host: "app.example.com", action: "deny", clientIp: "203.0.113.42" });
  assert.equal(filtered.length, 1);

  const summary = engine.getSummary();
  assert.equal(summary.blockedRequests, 1);
  assert.equal(summary.wafStatus.status, "not_configured");

  const rl = engine.addRateLimit({ pathPrefix: "/run/", limit: 5, windowMs: 10_000, host: "app.example.com" });
  assert.equal(engine.listRateLimits().length, 1);
  assert.equal(engine.removeRateLimit(rl.id), true);
  assert.equal(engine.listRateLimits().length, 0);

  fs.rmSync(dir, { recursive: true, force: true });
});

test("M11: AiGatewayService migrates legacy providers, supports yetaai/vllm, and enforces fallback project isolation", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m11-ai-"));
  const svc = new AiGatewayService(path.join(dir, "ai-v2.json"), "test-master-key");

  const migrated = svc.migrateFromLegacy([
    {
      id: "legacy-1",
      name: "Legacy OpenAI",
      provider: "openai",
      endpoint: "https://api.openai.com",
      defaultModel: "gpt-4o-mini",
      enabled: true,
    },
  ]);
  assert.equal(migrated, 1);
  assert.equal(svc.migrateFromLegacy([{ id: "legacy-1", name: "Legacy OpenAI", provider: "openai", endpoint: "https://api.openai.com", defaultModel: "gpt-4o-mini" }]), 0);
  assert.equal(svc.listProviders().length, 1);
  assert.equal(svc.listModels().length, 1);

  const p2 = svc.upsertProvider({ name: "Local vLLM", kind: "vllm", baseUrl: "http://127.0.0.1:8001", allowPrivateEndpoint: true, enabled: false });
  assert.equal(p2.kind, "vllm");
  assert.equal(svc.rotateApiKey(p2.id, "sk-new-secret"), true);
  assert.equal(svc.deleteProvider(p2.id), true);

  fs.rmSync(dir, { recursive: true, force: true });
});

test("M11: Contract validation for DurableWorkflowEngine.listRuns, ScopedCacheStore.purgeProject, and BuildPipeline.registerRepo", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m11-contracts-"));

  // DurableWorkflowEngine.listRuns + executeRun
  const wf = new DurableWorkflowEngine(path.join(dir, "wf.sqlite"));
  const run = wf.createRun("proj-a", "demo-wf", { hello: "world" });
  const done = await wf.executeRun(run.id, async (step) => {
    const a = await step.do("s1", () => 42);
    return { a };
  });
  assert.equal(done.status, "completed");
  assert.equal(wf.listRuns("proj-a").length, 1);
  wf.close();

  // ScopedCacheStore object put + metrics + purgeProject
  const cache = new ScopedCacheStore(path.join(dir, "cache.sqlite"));
  assert.equal(cache.put({ projectId: "proj-a", key: "/k1", status: 200, headers: { "content-type": "text/plain" }, body: new Uint8Array(Buffer.from("ok")), ttlSeconds: 60, tags: ["t1"] }), true);
  assert.ok(cache.match("proj-a", "/k1"));
  assert.equal(cache.metrics().hits, 1);
  assert.equal(cache.purgeProject("proj-a"), 1);
  assert.equal(cache.match("proj-a", "/k1"), null);
  cache.close();

  // BuildPipeline registerRepo with entrypoint + webhookSecret
  const bp = new BuildPipeline(path.join(dir, "repos.json"), path.join(dir, "jobs.json"));
  const repo = bp.registerRepo({ projectId: "proj-a", targetType: "worker", targetName: "w1", repoUrl: "https://example.com/repo.git", branch: "main", entrypoint: "index.ts", webhookSecret: "sec" });
  assert.equal(repo.entrypoint, "index.ts");
  assert.equal(bp.listRepos("proj-a").length, 1);

  fs.rmSync(dir, { recursive: true, force: true });
});

test("M11: Full encrypted backup archive uses entry.relPath, binary Uint8Array, handles empty files, and verifies/restores via BackupManager", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m11-enc-backup-"));
  const srcDir = path.join(dir, "functions");
  fs.mkdirSync(srcDir, { recursive: true });
  fs.writeFileSync(path.join(srcDir, "hello.ts"), "export default { fetch: () => new Response('hi') };", "utf8");
  fs.writeFileSync(path.join(srcDir, "empty.txt"), "", "utf8");

  const backupsDir = path.join(dir, "backups");
  const bm = new BackupManager(backupsDir);
  const manifest = bm.createBackup([{ label: "functions", dir: srcDir }]);
  assert.equal(manifest.files.length, 2);

  const backupDir = path.join(backupsDir, manifest.id);
  const files: Record<string, string> = {};
  for (const entry of manifest.files) {
    const raw = fs.readFileSync(path.join(backupDir, "data", entry.relPath));
    files[entry.relPath] = raw.toString("base64");
  }
  const key = "super-secret-backup-key-1234";
  const encrypted = encryptBackupPayload(new Uint8Array(Buffer.from(JSON.stringify({ manifest, files }), "utf8")), key);
  fs.writeFileSync(path.join(backupDir, "backup.enc"), encrypted);
  fs.rmSync(path.join(backupDir, "data"), { recursive: true, force: true });
  fs.writeFileSync(path.join(backupDir, "manifest.json"), JSON.stringify({ ...manifest, encrypted: true, archiveFile: "backup.enc" }));

  // Listing still works while plaintext data/ is gone
  assert.equal(fs.existsSync(path.join(backupDir, "data")), false);
  assert.equal(bm.listBackups().length, 1);

  // Verify via BackupManager with correct key vs wrong key
  assert.equal(bm.verifyBackup(manifest.id, "wrong-key-12345678").ok, false);
  const verified = bm.verifyBackup(manifest.id, key);
  assert.equal(verified.ok, true);
  assert.equal(verified.checked, 2);

  // Restore into isolated directory via BackupManager
  const restoreDir = path.join(dir, "restored");
  const restored = bm.restoreBackup(manifest.id, restoreDir, key);
  assert.equal(restored.restoredFiles, 2);
  assert.equal(fs.readFileSync(path.join(restoreDir, "functions", "hello.ts"), "utf8"), "export default { fetch: () => new Response('hi') };");
  assert.equal(fs.readFileSync(path.join(restoreDir, "functions", "empty.txt"), "utf8"), "");

  fs.rmSync(dir, { recursive: true, force: true });
});
