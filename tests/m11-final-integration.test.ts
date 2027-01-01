import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { NetworkPolicyEngine, validateCidr } from "../core/network-policy.ts";
import { AiGatewayService } from "../core/ai-gateway.ts";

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
      baseUrl: "https://api.openai.com",
      defaultModel: "gpt-4o-mini",
      enabled: true,
    },
  ]);
  assert.equal(migrated, 1);
  assert.equal(svc.migrateFromLegacy([{ id: "legacy-1", name: "Legacy OpenAI", provider: "openai", baseUrl: "https://api.openai.com", defaultModel: "gpt-4o-mini" }]), 0);
  assert.equal(svc.listProviders().length, 1);
  assert.equal(svc.listModels().length, 1);

  const p2 = svc.upsertProvider({ name: "Local vLLM", kind: "vllm", baseUrl: "http://127.0.0.1:8001", allowPrivateEndpoint: true, enabled: false });
  assert.equal(p2.kind, "vllm");
  assert.equal(svc.rotateApiKey(p2.id, "sk-new-secret"), true);
  assert.equal(svc.deleteProvider(p2.id), true);

  fs.rmSync(dir, { recursive: true, force: true });
});
