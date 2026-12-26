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

  const ai = new AiGatewayRegistry(path.join(tmpDir, "ai.json"));
  ai.addProvider({ name: "Local Ollama", provider: "ollama", endpoint: "http://localhost:11434", defaultModel: "llama3.2", enabled: true });
  assert.equal(ai.list().length, 1);

  const browser = new BrowserJobRegistry(path.join(tmpDir, "browser.json"));
  browser.enqueue("https://example.com", "screenshot");
  assert.equal(browser.list().length, 1);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
