import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { AiGatewayService } from "../core/ai-gateway.ts";

test("M05: AI Gateway encrypts keys, enforces enabled/project scope, runs chat+embeddings against disposable upstream, and falls back", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m05-"));
  let failPrimary = false;
  let lastAuthHeader = "";

  // Test-only disposable local OpenAI-compatible upstream server
  const server = http.createServer((req, res) => {
    lastAuthHeader = String(req.headers.authorization || "");
    if (req.url === "/primary/v1/chat/completions" && failPrimary) {
      res.writeHead(503, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "upstream overloaded" }));
      return;
    }
    if (req.url?.endsWith("/v1/embeddings")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ data: [{ embedding: [0.1, 0.2, 0.3] }], usage: { prompt_tokens: 4, completion_tokens: 0 } }));
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      choices: [{ message: { role: "assistant", content: req.url?.startsWith("/fallback") ? "from-fallback" : "from-primary" } }],
      usage: { prompt_tokens: 10, completion_tokens: 5 },
    }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;

  try {
    const file = path.join(tmp, "ai.json");
    const gw = new AiGatewayService(file, "strong-test-master-key-for-m05-encryption");

    const p1 = gw.upsertProvider({
      name: "local-primary",
      kind: "custom-openai",
      baseUrl: `http://127.0.0.1:${port}/primary`,
      enabled: true,
      allowPrivateEndpoint: true,
      apiKey: "sk-super-secret-key-123",
    });
    const p2 = gw.upsertProvider({
      name: "local-fallback",
      kind: "custom-openai",
      baseUrl: `http://127.0.0.1:${port}/fallback`,
      enabled: true,
      allowPrivateEndpoint: true,
      apiKey: "sk-fallback-key-456",
    });

    // API key must never be stored in plaintext or returned in listProviders()
    const rawDisk = fs.readFileSync(file, "utf8");
    assert.equal(rawDisk.includes("sk-super-secret-key-123"), false);
    assert.equal(p1.hasApiKey, true);
    assert.equal((p1 as Record<string, unknown>).apiKeyEnc, undefined);

    gw.upsertModel({
      alias: "chat-default",
      providerId: p1.id,
      upstreamModel: "gpt-test",
      capabilities: ["chat", "embeddings"],
      fallbackAlias: "chat-backup",
      allowedProjects: ["proj-a"],
      inputCostPer1M: 1.0,
      outputCostPer1M: 2.0,
    });
    gw.upsertModel({
      alias: "chat-backup",
      providerId: p2.id,
      upstreamModel: "gpt-backup",
      capabilities: ["chat"],
      allowedProjects: ["proj-a"],
    });

    // Cross-project denied
    const denied = await gw.run("proj-b", "chat-default", { prompt: "hello" });
    assert.equal(denied.ok, false);
    assert.equal(denied.status, 403);

    // Primary chat succeeds and sends decrypted bearer token
    const okChat = await gw.run("proj-a", "chat-default", { prompt: "hello" });
    assert.equal(okChat.ok, true);
    assert.equal(lastAuthHeader, "Bearer sk-super-secret-key-123");

    // Embeddings succeeds
    const okEmb = await gw.run("proj-a", "chat-default", { input: "embed me" }, { capability: "embeddings" });
    assert.equal(okEmb.ok, true);

    // Fallback triggers when primary returns 503
    failPrimary = true;
    const fb = await gw.run("proj-a", "chat-default", { prompt: "hello" });
    assert.equal(fb.ok, true);
    assert.equal(fb.fallbackUsed, true);

    // Disabled provider rejected
    gw.upsertProvider({ id: p2.id, name: "local-fallback", kind: "custom-openai", baseUrl: `http://127.0.0.1:${port}/fallback`, enabled: false, allowPrivateEndpoint: true });
    const disabledRes = await gw.run("proj-a", "chat-backup", { prompt: "hello" });
    assert.equal(disabledRes.ok, false);
    assert.equal(disabledRes.status, 503);

    // Usage telemetry recorded with real provider token counts and cost (or "unknown" when unrated)
    const usage = gw.listUsage("proj-a");
    assert.ok(usage.length >= 3);
    assert.equal(usage.some((u) => u.fallbackUsed && u.estimatedCostUsd === "unknown"), true);
    assert.equal(usage.some((u) => !u.fallbackUsed && typeof u.estimatedCostUsd === "number"), true);
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
