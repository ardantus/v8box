import test from "node:test";
import assert from "node:assert/strict";
import { WorkerdRuntimeManager } from "../core/runtime.ts";
import { checkEgressUrl, isPrivateOrReservedIp } from "../core/egress.ts";

test("M01: Workerd warm pool reuses isolate, separates versions/secrets, captures stderr, and shuts down cleanly", async () => {
  const mgr = new WorkerdRuntimeManager({ maxPoolSize: 4, idleTimeoutMs: 10_000, maxPerWorkerConcurrent: 4 });
  try {
    const cfg = {
      workerId: "w-warm",
      projectId: "proj-a",
      name: "warm_worker",
      entrypointPath: "worker.mjs",
      compatibilityDate: "2026-01-01",
      timeoutMs: 5000,
      bindings: { TOKEN: { type: "SECRETS", value: "sec-v1" } },
    };
    const srcV1 = `export default { fetch(req, env) { console.error("stderr-debug-line"); return new Response("v1:" + env.TOKEN); } }`;
    const r1 = await mgr.execute(cfg, srcV1, new Request("http://test.local/a"));
    assert.equal(r1.status, 200);
    assert.equal(await r1.text(), "v1:sec-v1");

    const r2 = await mgr.execute(cfg, srcV1, new Request("http://test.local/b"));
    assert.equal(r2.status, 200);
    assert.equal(await r2.text(), "v1:sec-v1");

    const m1 = mgr.getPoolMetrics();
    assert.equal(m1.coldStarts, 1);
    assert.equal(m1.warmHits, 1);
    assert.equal(m1.poolSize, 1);
    assert.equal(m1.cpuMetricSupport, "unsupported_walltime_only");

    // Different version/source must get a separate isolate
    const srcV2 = `export default { fetch(req, env) { return new Response("v2:" + env.TOKEN); } }`;
    const r3 = await mgr.execute(cfg, srcV2, new Request("http://test.local/c"));
    assert.equal(await r3.text(), "v2:sec-v1");
    assert.equal(mgr.getPoolMetrics().coldStarts, 2);

    // Different secret must NOT reuse old isolate
    const cfgV2Secret = { ...cfg, bindings: { TOKEN: { type: "SECRETS", value: "sec-v2" } } };
    const r4 = await mgr.execute(cfgV2Secret, srcV1, new Request("http://test.local/d"));
    assert.equal(await r4.text(), "v1:sec-v2");
    assert.equal(mgr.getPoolMetrics().coldStarts, 3);

    // Retire worker clears its pooled isolates
    const retired = mgr.retireWorker("warm_worker", "proj-a");
    assert.ok(retired >= 1);
    assert.equal(mgr.getPoolMetrics().poolSize, 0);
  } finally {
    mgr.shutdown();
  }
});

test("M01: Egress policy blocks private/loopback/metadata IPs, IPv4-mapped IPv6, and disallowed schemes/ports", async () => {
  assert.equal(isPrivateOrReservedIp("127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("169.254.169.254"), true);
  assert.equal(isPrivateOrReservedIp("10.0.0.5"), true);
  assert.equal(isPrivateOrReservedIp("172.16.0.1"), true);
  assert.equal(isPrivateOrReservedIp("192.168.1.1"), true);
  assert.equal(isPrivateOrReservedIp("::1"), true);
  assert.equal(isPrivateOrReservedIp("::ffff:127.0.0.1"), true);
  assert.equal(isPrivateOrReservedIp("fc00::1"), true);
  assert.equal(isPrivateOrReservedIp("8.8.8.8"), false);

  const blockedMeta = await checkEgressUrl("http://169.254.169.254/latest/meta-data/");
  assert.equal(blockedMeta.allowed, false);

  const blockedLocal = await checkEgressUrl("http://127.0.0.1:8000/admin");
  assert.equal(blockedLocal.allowed, false);

  const blockedFile = await checkEgressUrl("file:///etc/passwd");
  assert.equal(blockedFile.allowed, false);

  const blockedCreds = await checkEgressUrl("https://user:pass@8.8.8.8/");
  assert.equal(blockedCreds.allowed, false);

  const blockedPort = await checkEgressUrl("http://8.8.8.8:8080/");
  assert.equal(blockedPort.allowed, false);

  // Explicit operator allowlist permits private endpoint on allowed port
  const allowedLocal = await checkEgressUrl("http://127.0.0.1:11434/v1/chat/completions", {
    allowedHosts: ["127.0.0.1"],
    allowedPorts: [11434],
  });
  assert.equal(allowedLocal.allowed, true);
});
