import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { buildAssetManifest, parseHeadersFile, parseRedirectsFile, resolveHeadersForPath, resolveRedirectForPath } from "../core/pages.ts";
import { DurableObjectStore } from "../core/durable_objects.ts";
import { SecretStore, RouteRegistry } from "../core/secrets.ts";
import { DeploymentStore } from "../core/deployments.ts";
import { TelemetryStore } from "../core/observability.ts";
import { CloudflareIntegrationManager } from "../core/cloudflare.ts";
import { BackupManager } from "../core/backup.ts";
import { runCli } from "../cli.ts";

test("M05: Pages asset manifest, _headers, and _redirects parsing & matching", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m05-"));
  fs.writeFileSync(path.join(tmpDir, "index.html"), "<h1>Hello</h1>");
  const manifest = buildAssetManifest(tmpDir);
  assert.equal(manifest.length, 1);
  assert.equal(manifest[0].path, "/index.html");
  assert.ok(manifest[0].etag.startsWith('"'));

  const headers = parseHeadersFile("/*\n  X-Frame-Options: DENY\n  Cache-Control: public, max-age=60\n");
  assert.equal(resolveHeadersForPath(headers, "/index.html")["X-Frame-Options"], "DENY");

  const redirects = parseRedirectsFile("/old /new 301\n/docs/* /v2/docs 302\n");
  assert.equal(resolveRedirectForPath(redirects, "/old")?.status, 301);
  assert.equal(resolveRedirectForPath(redirects, "/docs/intro")?.to, "/v2/docs");
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M11: DurableObjectStore serializes operations, persists state, and fires alarms", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m11-"));
  const dbPath = path.join(tmpDir, "do.sqlite");
  const store1 = new DurableObjectStore(dbPath);

  await Promise.all([
    store1.runSerialized("counter", "room-1", () => {
      const n = store1.get<number>("counter", "room-1", "val") || 0;
      store1.put("counter", "room-1", "val", n + 1);
    }),
    store1.runSerialized("counter", "room-1", () => {
      const n = store1.get<number>("counter", "room-1", "val") || 0;
      store1.put("counter", "room-1", "val", n + 1);
    }),
  ]);
  store1.setAlarm("counter", "room-1", Date.now() - 10);
  store1.close();

  const store2 = new DurableObjectStore(dbPath);
  assert.equal(store2.get<number>("counter", "room-1", "val"), 2);
  assert.equal(store2.getDueAlarms().length, 1);
  store2.clearAlarm("counter", "room-1");
  assert.equal(store2.getDueAlarms().length, 0);
  store2.close();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M12: SecretStore encrypts at rest, masks in list, and RouteRegistry resolves hosts", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m12-"));
  const secFile = path.join(tmpDir, "secrets.enc.json");
  const s1 = new SecretStore("master-key-123", secFile);
  s1.put("proj-1", "production", "API_KEY", "super-secret-value");

  const rawFile = fs.readFileSync(secFile, "utf8");
  assert.ok(!rawFile.includes("super-secret-value"));
  assert.equal(s1.listMasked("proj-1")[0].maskedValue, "••••••••");

  const s2 = new SecretStore("master-key-123", secFile);
  assert.equal(s2.decryptForRuntime("proj-1", "production", "API_KEY"), "super-secret-value");

  const routes = new RouteRegistry(path.join(tmpDir, "routes.json"));
  routes.add({ projectId: "proj-1", hostname: "app.local", pattern: "/api/*", targetType: "worker", targetName: "api.ts", tlsMode: "local" });
  assert.equal(routes.resolve("app.local:8000", "/api/users")?.targetName, "api.ts");
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M13: DeploymentStore versions artifacts and supports atomic rollback", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m13-"));
  const store = new DeploymentStore(path.join(tmpDir, "dep.json"), path.join(tmpDir, "artifacts"));

  const v1 = store.create({ projectId: "p1", targetType: "worker", targetName: "api.ts", content: "v1-code" });
  const v2 = store.create({ projectId: "p1", targetType: "worker", targetName: "api.ts", content: "v2-code" });
  assert.equal(store.getActive("p1", "api.ts")?.id, v2.id);

  store.rollback(v1.id);
  assert.equal(store.getActive("p1", "api.ts")?.id, v1.id);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M14: TelemetryStore records real requests and exports Prometheus metrics", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m14-"));
  const tel = new TelemetryStore(path.join(tmpDir, "tel.jsonl"));
  tel.record({ method: "GET", path: "/run/hello", status: 200, durationMs: 12 });
  tel.record({ method: "GET", path: "/run/fail", status: 500, durationMs: 8, error: "token=secret123" });

  const sum = tel.summarize();
  assert.equal(sum.totalRequests, 2);
  assert.equal(sum.errorCount, 1);
  assert.ok(tel.toPrometheusText().includes("v8box_http_requests_total 2"));
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M15: CloudflareIntegrationManager defaults to standalone-local and verifies token safely", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m15-"));
  const cf = new CloudflareIntegrationManager(path.join(tmpDir, "cf.json"));
  assert.equal(cf.getSafeConfig().mode, "standalone-local");
  assert.equal(cf.getSafeConfig().enabled, false);

  const mockFetch = (async () => ({
    status: 200,
    json: async () => ({ success: true, result: { status: "active" } }),
  })) as unknown as typeof fetch;
  const check = await cf.verifyToken("test-token", mockFetch);
  assert.equal(check.ok, true);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M16: V8Box CLI help & doctor commands exit 0", async () => {
  assert.equal(await runCli(["--help"]), 0);
  assert.equal(await runCli(["doctor", "--json"]), 0);
});

test("M17: BackupManager creates, verifies checksums, and restores into isolated directory", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m17-"));
  const srcDir = path.join(tmpDir, "src");
  const bkDir = path.join(tmpDir, "backups");
  const restoreDir = path.join(tmpDir, "restored");
  fs.mkdirSync(srcDir, { recursive: true });
  fs.writeFileSync(path.join(srcDir, "hello.ts"), "export default () => 'ok';");

  const mgr = new BackupManager(bkDir);
  const manifest = mgr.createBackup([{ label: "functions", dir: srcDir }]);
  assert.equal(manifest.files.length, 1);
  assert.equal(mgr.verifyBackup(manifest.id).ok, true);

  const res = mgr.restoreBackup(manifest.id, restoreDir);
  assert.equal(res.restoredFiles, 1);
  assert.equal(fs.readFileSync(path.join(restoreDir, "functions", "hello.ts"), "utf8"), "export default () => 'ok';");
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
