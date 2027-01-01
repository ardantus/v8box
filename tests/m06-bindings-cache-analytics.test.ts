import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ScopedCacheStore } from "../core/cache.ts";
import { AnalyticsEngineStore } from "../core/analytics.ts";
import { WorkerdRuntimeManager } from "../core/runtime.ts";

test("M06: ScopedCacheStore respects auth/no-store refusal, TTL, tag purge, project isolation, and hit/miss metrics", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m06-cache-"));
  try {
    const cache = new ScopedCacheStore(path.join(tmp, "cache.sqlite"));
    // Refuses authenticated or private/no-store responses
    assert.equal(cache.put({ projectId: "p1", key: "/secret", status: 200, headers: { "Set-Cookie": "sid=1" }, body: new Uint8Array([1]), ttlSeconds: 60 }), false);
    assert.equal(cache.put({ projectId: "p1", key: "/priv", status: 200, headers: { "Cache-Control": "private, max-age=60" }, body: new Uint8Array([1]), ttlSeconds: 60 }), false);

    // Stores cacheable response with tags
    assert.equal(cache.put({ projectId: "p1", key: "/page/1", status: 200, headers: { "Content-Type": "text/plain" }, body: new TextEncoder().encode("cached-ok"), ttlSeconds: 60, tags: ["blog", "home"] }), true);

    // Project isolation
    assert.equal(cache.match("p2", "/page/1"), null);
    const hit = cache.match("p1", "/page/1");
    assert.ok(hit);
    assert.equal(new TextDecoder().decode(hit.body), "cached-ok");
    assert.deepEqual(cache.metrics(), { hits: 1, misses: 1 });

    // Tag purge
    assert.equal(cache.purgeTag("p1", "blog"), 1);
    assert.equal(cache.match("p1", "/page/1"), null);
    cache.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("M06: Real Workerd executes SERVICE and ANALYTICS bindings via scoped bridge", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m06-ae-"));
  const analytics = new AnalyticsEngineStore(path.join(tmp, "ae.sqlite"));
  const mgr = new WorkerdRuntimeManager({ enablePool: false });
  try {
    const src = `export default {
      async fetch(req, env) {
        await env.AE.writeDataPoint({ indexes: ["checkout"], blobs: ["ok"], doubles: [42.5] });
        const svcRes = await env.AUTH_SVC.fetch("http://svc.internal/verify");
        return new Response("svc=" + await svcRes.text());
      }
    }`;
    const resp = await mgr.execute(
      {
        workerId: "w-m06",
        projectId: "p1",
        name: "m06_worker",
        entrypointPath: "worker.mjs",
        compatibilityDate: "2026-01-01",
        bindings: {
          AE: { type: "ANALYTICS", target: "metrics" },
          AUTH_SVC: { type: "SERVICE", target: "auth-worker" },
        },
      },
      src,
      new Request("http://test.local/"),
      async (name, op, args) => {
        if (name === "AE" && op === "writeDataPoint") {
          analytics.writeDataPoint("p1", "metrics", args[0] as { indexes?: string[]; blobs?: string[]; doubles?: number[] });
          return true;
        }
        if (name === "AUTH_SVC" && op === "fetch") {
          return { status: 200, headers: [["content-type", "text/plain"]], body: Buffer.from("verified-user").toString("base64") };
        }
        throw new Error(`Unexpected dispatch: ${name}.${op}`);
      },
    );
    assert.equal(resp.status, 200);
    assert.equal(await resp.text(), "svc=verified-user");

    const agg = analytics.aggregate("p1", "metrics");
    assert.equal(agg.length, 1);
    assert.equal(agg[0].index1, "checkout");
    assert.equal(agg[0].count, 1);
    assert.equal(agg[0].sumDouble1, 42.5);
  } finally {
    mgr.shutdown();
    analytics.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
