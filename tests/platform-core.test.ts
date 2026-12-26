import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { WorkerdRuntimeManager, LegacyDenoAdapter } from "../core/runtime.ts";
import { BindingRegistry, parseWranglerConfig } from "../core/bindings.ts";
import { D1Database } from "../core/d1.ts";
import { LocalR2Bucket } from "../core/r2.ts";
import { KVStore } from "../core/kv.ts";
import { DurableQueueStore } from "../core/queues.ts";
import { CronRegistry, isValidCronExpression, matchesCronUtc } from "../core/cron.ts";

test("M03: WorkerdRuntimeManager validates config and generates Cap'n Proto config", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m03-"));
  const mgr = new WorkerdRuntimeManager({ workDir: tmpDir });

  const capnp = mgr.generateConfig({
    workerId: "w1",
    name: "hello_api",
    entrypointPath: "./functions/hello.mjs",
    compatibilityDate: "2026-01-01",
    compatibilityFlags: ["nodejs_compat"],
    bindings: { APP_ENV: { type: "ENV", value: "production" } },
  });

  assert.ok(capnp.includes('compatibilityDate = "2026-01-01"'));
  assert.ok(capnp.includes('name = "APP_ENV"'));
  assert.equal(mgr.validateConfig({ workerId: "w1", name: "bad/name", entrypointPath: "a", compatibilityDate: "2026-01-01" }).ok, false);

  const legacy = new LegacyDenoAdapter();
  assert.equal((await legacy.health()).status, "ready");
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M04: BindingRegistry enforces scoped access and parseWranglerConfig reports diagnostics", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m04-"));
  const reg = new BindingRegistry(path.join(tmpDir, "bindings.json"));

  reg.setWorkerBindings({
    workerName: "api.ts",
    projectId: "proj-1",
    compatibilityDate: "2026-01-01",
    routes: ["/api/*"],
    enabled: true,
    bindings: [{ name: "DB", type: "DB", target: "crm" }],
  });

  assert.equal(reg.canAccessResource("api.ts", "DB", "crm"), true);
  assert.equal(reg.canAccessResource("api.ts", "DB", "other_db"), false);

  const parsed = parseWranglerConfig(
    `{
      // comment
      "name": "my-worker",
      "compatibility_date": "2026-01-01",
      "d1_databases": [{ "binding": "DB", "database_name": "crm" }],
      "unsupported_flag": true
    }`,
    "jsonc",
  );
  assert.equal(parsed.name, "my-worker");
  assert.equal(parsed.bindings.length, 1);
  assert.ok(parsed.diagnostics[0].includes("unsupported_flag"));
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M06: D1Database supports prepare, bind, run, first, all, batch, and exec", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m06-"));
  const d1 = new D1Database("crm_test", tmpDir);

  await d1.exec("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);");
  const ins = await d1.prepare("INSERT INTO users (name) VALUES (?)").bind("Andi").run();
  assert.equal(ins.meta.changes, 1);

  const first = await d1.prepare("SELECT name FROM users WHERE name = ?").bind("Andi").first("name");
  assert.equal(first, "Andi");

  const batchRes = await d1.batch([
    d1.prepare("SELECT * FROM users"),
  ]);
  assert.equal(batchRes[0].results.length, 1);
  assert.deepEqual(d1.listTables(), ["users"]);

  d1.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M07: LocalR2Bucket supports put, head, get, list, delete, and path traversal protection", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m07-"));
  const bucket = new LocalR2Bucket("assets-bucket", tmpDir);

  const meta = await bucket.put("images/logo.txt", "v8box-logo", { contentType: "text/plain" });
  assert.equal(meta.size, 10);

  const obj = await bucket.get("images/logo.txt");
  assert.equal(obj?.body.toString("utf8"), "v8box-logo");

  const listed = await bucket.list({ prefix: "images/" });
  assert.equal(listed.objects.length, 1);

  await assert.rejects(() => bucket.put("../escape.txt", "bad"), /Path traversal/);

  await bucket.delete("images/logo.txt");
  assert.equal(await bucket.head("images/logo.txt"), null);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M08: KVStore supports namespaces, put/get/list with prefix, and TTL expiration", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m08-"));
  const kv = new KVStore(path.join(tmpDir, "kv.sqlite"));

  kv.put("sessions", "user:1", "alice", { metadata: { role: "admin" } });
  kv.put("sessions", "user:2", "bob", { expirationTtl: -1 }); // already expired

  assert.equal(kv.get("sessions", "user:1"), "alice");
  assert.equal(kv.get("sessions", "user:2"), null);
  assert.equal(kv.list("sessions", { prefix: "user:" }).length, 1);

  kv.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M09: DurableQueueStore supports enqueue, idempotency, pull/lease, ack, nack retry, and DLQ", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m09-"));
  const q = new DurableQueueStore(path.join(tmpDir, "queues.sqlite"));

  const id1 = q.enqueue("emails", { to: "a@example.com" }, { maxRetries: 2, idempotencyKey: "k1" });
  const idDup = q.enqueue("emails", { to: "a@example.com" }, { maxRetries: 2, idempotencyKey: "k1" });
  assert.equal(id1, idDup);

  const batch1 = q.pull("emails", { batchSize: 5, leaseMs: 1 });
  assert.equal(batch1.length, 1);
  assert.equal(q.nack(batch1[0].id, 0), "requeued");

  const batch2 = q.pull("emails", { batchSize: 5, leaseMs: 5000 });
  assert.equal(batch2.length, 1);
  assert.equal(q.nack(batch2[0].id, 0), "dlq");

  assert.equal(q.stats("emails").dlq, 1);
  q.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M10: CronRegistry validates expressions, persists schedules, and matches UTC dates", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m10-"));
  const cronFile = path.join(tmpDir, "crons.json");

  assert.equal(isValidCronExpression("*/5 * * * *"), true);
  assert.equal(isValidCronExpression("invalid"), false);
  assert.equal(matchesCronUtc("0 12 * * *", new Date("2026-12-26T12:00:00Z")), true);
  assert.equal(matchesCronUtc("0 12 * * *", new Date("2026-12-26T12:05:00Z")), false);

  const reg1 = new CronRegistry(cronFile);
  const s = reg1.create("cleanup.ts", "0 12 * * *");
  const reg2 = new CronRegistry(cronFile);
  assert.equal(reg2.getDueSchedules(new Date("2026-12-26T12:00:00Z")).length, 1);
  reg2.markResult(s.id, "success");
  assert.equal(reg2.list()[0].lastStatus, "success");

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
