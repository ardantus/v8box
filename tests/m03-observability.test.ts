import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { TelemetryStore } from "../core/observability.ts";

test("M03: Deterministic UTC time buckets, p50/p95/p99, monotonic Prometheus counters past retention, and JSONL migration", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m03-"));
  try {
    const jsonlPath = path.join(tmp, "telemetry.jsonl");
    // Seed legacy JSONL with 1 valid line and 1 corrupt line
    fs.writeFileSync(jsonlPath, [
      JSON.stringify({ timestamp: "2027-01-01T00:00:00.000Z", method: "GET", path: "/legacy", status: 200, durationMs: 12 }),
      "{corrupt-json-line",
    ].join("\n") + "\n");

    const store = new TelemetryStore(jsonlPath, 20);
    assert.equal(store.getCounter("http_requests_total"), 1);

    // Deterministic 3-bucket fixture: 10:00, 10:05 (empty), 10:10
    const baseMs = Date.parse("2027-01-01T10:00:00.000Z");
    store.record({ timestamp: new Date(baseMs + 10_000).toISOString(), method: "GET", path: "/run/a", status: 200, durationMs: 10, targetType: "worker", projectId: "p1" });
    store.record({ timestamp: new Date(baseMs + 20_000).toISOString(), method: "GET", path: "/run/a", status: 404, durationMs: 50, targetType: "worker", projectId: "p1" });
    store.record({ timestamp: new Date(baseMs + 30_000).toISOString(), method: "GET", path: "/run/a", status: 500, durationMs: 200, targetType: "worker", projectId: "p1" });
    // Bucket 10:10 (skip 10:05)
    store.record({ timestamp: new Date(baseMs + 610_000).toISOString(), method: "GET", path: "/pages/site", status: 304, durationMs: 5, targetType: "pages", projectId: "p1" });

    const series = store.queryTimeSeries({
      fromMs: baseMs,
      toMs: baseMs + 900_000,
      bucketSeconds: 300,
      projectId: "p1",
    });
    assert.equal(series.buckets.length, 3);
    assert.equal(series.buckets[0].requests, 3);
    assert.equal(series.buckets[0].errors4xx, 1);
    assert.equal(series.buckets[0].errors5xx, 1);
    assert.equal(series.buckets[1].requests, 0); // zero-filled empty bucket
    assert.equal(series.buckets[2].requests, 1);
    assert.equal(series.totalRequests, 4);
    assert.equal(series.p95LatencyMs, 200);

    // Exceed maxEvents (20) and verify monotonic Prometheus counter does NOT decrease
    for (let i = 0; i < 30; i++) {
      store.record({ method: "GET", path: `/load/${i}`, status: 200, durationMs: 15 });
    }
    store.prune();
    const prom = store.toPrometheusText();
    assert.match(prom, /v8box_http_requests_total 35/);
    assert.match(prom, /v8box_http_latency_ms_bucket\{le="50"\}/);
    store.close();

    // Restart persistence: monotonic counter survives reopen and JSONL is not re-imported
    const reopened = new TelemetryStore(jsonlPath, 20);
    assert.equal(reopened.getCounter("http_requests_total"), 35);
    reopened.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
