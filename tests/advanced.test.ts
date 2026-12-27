import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  WorkflowEngine,
  ContainerRegistry,
  VectorStore,
  AiGatewayRegistry,
  BrowserJobRegistry,
} from "../core/advanced.ts";

test("M18: WorkflowEngine executes multi-step durable workflows and persists state", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m18-"));
  const wf = new WorkflowEngine(path.join(tmpDir, "wf.json"));
  const run = await wf.execute("deploy-pipeline", [
    { name: "build", run: () => 21 },
    { name: "double", run: (prev) => Number(prev) * 2 },
  ]);
  assert.equal(run.status, "completed");
  assert.equal(run.steps[1].output, 42);
  assert.equal(wf.list().length, 1);
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test("M18: ContainerRegistry, VectorStore, AiGatewayRegistry, and BrowserJobRegistry persist", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m18b-"));

  const containers = new ContainerRegistry(path.join(tmpDir, "containers.json"));
  containers.register("redis-sidecar", "valkey/valkey:latest", 6379);
  assert.equal(containers.list().length, 1);

  const vec = new VectorStore(path.join(tmpDir, "vectors.json"));
  vec.upsert("docs", "doc-1", [1, 0, 0], { title: "V8Box" });
  vec.upsert("docs", "doc-2", [0, 1, 0], { title: "Other" });
  const hits = vec.query("docs", [0.9, 0.1, 0], 1);
  assert.equal(hits[0].id, "doc-1");

  const ai = new AiGatewayRegistry(path.join(tmpDir, "ai.json"), "test-master-key");
  const or = ai.addProvider({ name: "OpenRouter", provider: "openrouter", apiKey: "sk-or-secret" });
  const ant = ai.addProvider({ name: "Claude", provider: "anthropic", apiKey: "sk-ant-secret" });
  const cf = ai.addProvider({ name: "CF AI", provider: "cloudflare", accountId: "acc123", apiKey: "cf-tok" });
  ai.addProvider({ name: "YetaAI", provider: "yetaai", apiKey: "yeta-tok" });
  ai.addProvider({ name: "Gemini", provider: "gemini", apiKey: "gem-tok" });
  ai.addProvider({ name: "OpenAI", provider: "openai", apiKey: "sk-openai" });
  assert.equal(ai.list().length, 6);
  assert.equal(cf.endpoint, "https://api.cloudflare.com/client/v4/accounts/acc123/ai/v1");
  assert.ok(!fs.readFileSync(path.join(tmpDir, "ai.json"), "utf8").includes("sk-or-secret"));
  assert.equal(ai.buildUpstreamRequest(or.id, "hi").headers["Authorization"], "Bearer sk-or-secret");
  assert.equal(ai.buildUpstreamRequest(ant.id, "hi").headers["x-api-key"], "sk-ant-secret");

  const browser = new BrowserJobRegistry(path.join(tmpDir, "browser.json"));
  browser.enqueue("https://example.com", "screenshot");
  assert.equal(browser.list().length, 1);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
