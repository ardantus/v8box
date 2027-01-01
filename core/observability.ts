import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { DatabaseSync } from "node:sqlite";
import { redactSecrets } from "./security.ts";

export type TelemetryTargetType = "worker" | "pages" | "admin" | "security" | "queue" | "cron" | "do" | "ai" | "other";

export interface TelemetryEvent {
  requestId?: string;
  timestamp: string;
  method: string;
  path: string;
  status: number;
  durationMs: number;
  projectId?: string;
  workerName?: string;
  targetType?: TelemetryTargetType;
  bytesIn?: number;
  bytesOut?: number;
  versionId?: string;
  environment?: string;
  clientIpHash?: string;
  cacheStatus?: string;
  securityRuleId?: string;
  error?: string;
}

export interface TimeBucketPoint {
  bucketStart: string;
  requests: number;
  errors4xx: number;
  errors5xx: number;
  avgLatencyMs: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  p99LatencyMs: number;
  bytesIn: number;
  bytesOut: number;
}

export interface TimeSeriesResult {
  range: string;
  bucketSeconds: number;
  from: string;
  to: string;
  totalRequests: number;
  errors4xx: number;
  errors5xx: number;
  p50LatencyMs: number;
  p95LatencyMs: number;
  p99LatencyMs: number;
  buckets: TimeBucketPoint[];
}

function percentile(sorted: number[], p: number): number {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

/**
 * M03: Real Observability — SQLite WAL structured telemetry, monotonic Prometheus counters,
 * latency histograms, and UTC time-bucketed analytics with legacy JSONL migration.
 */
export class TelemetryStore {
  private db: DatabaseSync;
  private filePath: string;
  private maxEvents: number;
  private droppedEvents = 0;

  constructor(filePath = "./logs/telemetry.jsonl", maxEvents = 50000) {
    this.filePath = filePath;
    this.maxEvents = maxEvents;
    const dbPath = filePath.endsWith(".db") || filePath.endsWith(".sqlite")
      ? filePath
      : filePath.replace(/\.jsonl$/, "") + ".sqlite";
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      CREATE TABLE IF NOT EXISTS telemetry_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        request_id TEXT,
        ts_ms INTEGER NOT NULL,
        timestamp TEXT NOT NULL,
        method TEXT NOT NULL,
        path TEXT NOT NULL,
        status INTEGER NOT NULL,
        duration_ms REAL NOT NULL,
        project_id TEXT,
        worker_name TEXT,
        target_type TEXT DEFAULT 'worker',
        bytes_in INTEGER DEFAULT 0,
        bytes_out INTEGER DEFAULT 0,
        version_id TEXT,
        environment TEXT,
        client_ip_hash TEXT,
        cache_status TEXT,
        security_rule_id TEXT,
        error TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry_events(ts_ms);
      CREATE INDEX IF NOT EXISTS idx_telemetry_project_ts ON telemetry_events(project_id, ts_ms);
      CREATE TABLE IF NOT EXISTS telemetry_counters (
        name TEXT PRIMARY KEY,
        value INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS telemetry_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
    `);
    this.migrateLegacyJsonl();
  }

  private migrateLegacyJsonl(): void {
    if (!this.filePath.endsWith(".jsonl") || !fs.existsSync(this.filePath)) return;
    const migrated = this.db.prepare("SELECT value FROM telemetry_meta WHERE key = 'jsonl_migrated'").get() as { value: string } | undefined;
    if (migrated) return;
    try {
      const lines = fs.readFileSync(this.filePath, "utf8").split("\n").filter(Boolean);
      const insert = this.db.prepare(`
        INSERT INTO telemetry_events (request_id, ts_ms, timestamp, method, path, status, duration_ms, project_id, worker_name, target_type, error)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const line of lines) {
        try {
          const e = JSON.parse(line) as TelemetryEvent;
          const tsMs = Date.parse(e.timestamp) || Date.now();
          insert.run(
            e.requestId || crypto.randomUUID(),
            tsMs,
            e.timestamp || new Date(tsMs).toISOString(),
            e.method || "GET",
            e.path || "/",
            Number(e.status) || 200,
            Number(e.durationMs) || 0,
            e.projectId || null,
            e.workerName || null,
            e.targetType || "worker",
            e.error ? redactSecrets(e.error) : null,
          );
          this.incCounter("http_requests_total", 1);
          if ((e.status || 200) >= 400 || e.error) this.incCounter("http_errors_total", 1);
        } catch {
          // skip corrupt JSONL lines gracefully
        }
      }
      this.db.prepare("INSERT OR REPLACE INTO telemetry_meta (key, value) VALUES ('jsonl_migrated', ?)").run(new Date().toISOString());
    } catch {
      // ignore migration errors on unreadable legacy file
    }
  }

  private incCounter(name: string, delta = 1): void {
    this.db.prepare(`
      INSERT INTO telemetry_counters (name, value) VALUES (?, ?)
      ON CONFLICT(name) DO UPDATE SET value = value + excluded.value
    `).run(name, delta);
  }

  getCounter(name: string): number {
    const row = this.db.prepare("SELECT value FROM telemetry_counters WHERE name = ?").get(name) as { value: number } | undefined;
    return row?.value ?? 0;
  }

  record(event: Omit<TelemetryEvent, "timestamp"> & { timestamp?: string }): TelemetryEvent {
    const tsIso = event.timestamp || new Date().toISOString();
    const tsMs = Date.parse(tsIso) || Date.now();
    const entry: TelemetryEvent = {
      requestId: event.requestId || crypto.randomUUID(),
      timestamp: new Date(tsMs).toISOString(),
      method: event.method,
      path: event.path,
      status: event.status,
      durationMs: event.durationMs,
      projectId: event.projectId,
      workerName: event.workerName,
      targetType: event.targetType || "worker",
      bytesIn: event.bytesIn ?? 0,
      bytesOut: event.bytesOut ?? 0,
      versionId: event.versionId,
      environment: event.environment,
      clientIpHash: event.clientIpHash,
      cacheStatus: event.cacheStatus,
      securityRuleId: event.securityRuleId,
      error: event.error ? redactSecrets(event.error) : undefined,
    };

    try {
      this.db.prepare(`
        INSERT INTO telemetry_events (
          request_id, ts_ms, timestamp, method, path, status, duration_ms,
          project_id, worker_name, target_type, bytes_in, bytes_out,
          version_id, environment, client_ip_hash, cache_status, security_rule_id, error
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        entry.requestId ?? null,
        tsMs,
        entry.timestamp,
        entry.method,
        entry.path,
        entry.status,
        entry.durationMs,
        entry.projectId ?? null,
        entry.workerName ?? null,
        entry.targetType ?? "worker",
        entry.bytesIn ?? 0,
        entry.bytesOut ?? 0,
        entry.versionId ?? null,
        entry.environment ?? null,
        entry.clientIpHash ?? null,
        entry.cacheStatus ?? null,
        entry.securityRuleId ?? null,
        entry.error ?? null,
      );

      // Monotonic counters never decrease even when old rows are pruned
      this.incCounter("http_requests_total", 1);
      if (entry.status >= 400 || entry.error) this.incCounter("http_errors_total", 1);
      if (entry.status >= 400 && entry.status < 500) this.incCounter("http_errors_4xx_total", 1);
      if (entry.status >= 500) this.incCounter("http_errors_5xx_total", 1);
      if (entry.targetType) this.incCounter(`target_${entry.targetType}_total`, 1);

      // Latency histogram buckets (ms): 10, 50, 100, 250, 500, 1000, 5000, +Inf
      for (const le of [10, 50, 100, 250, 500, 1000, 5000]) {
        if (entry.durationMs <= le) this.incCounter(`latency_le_${le}`, 1);
      }
      this.incCounter("latency_le_inf", 1);

      // Periodic retention pruning
      if (this.getCounter("http_requests_total") % 500 === 0) {
        this.prune();
      }
    } catch {
      this.droppedEvents++;
    }
    return entry;
  }

  prune(): void {
    const row = this.db.prepare("SELECT COUNT(*) as c FROM telemetry_events").get() as { c: number };
    if (row.c > this.maxEvents) {
      const excess = row.c - this.maxEvents;
      this.db.prepare("DELETE FROM telemetry_events WHERE id IN (SELECT id FROM telemetry_events ORDER BY id ASC LIMIT ?)").run(excess);
    }
  }

  recent(limit = 100, projectId?: string, workerName?: string): TelemetryEvent[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];
    if (projectId) { clauses.push("project_id = ?"); params.push(projectId); }
    if (workerName) { clauses.push("worker_name = ?"); params.push(workerName); }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    params.push(limit);
    const rows = this.db.prepare(`
      SELECT request_id, timestamp, method, path, status, duration_ms, project_id, worker_name,
             target_type, bytes_in, bytes_out, version_id, environment, client_ip_hash,
             cache_status, security_rule_id, error
      FROM telemetry_events ${where} ORDER BY id DESC LIMIT ?
    `).all(...params) as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      requestId: (r.request_id as string) || undefined,
      timestamp: r.timestamp as string,
      method: r.method as string,
      path: r.path as string,
      status: Number(r.status),
      durationMs: Number(r.duration_ms),
      projectId: (r.project_id as string) || undefined,
      workerName: (r.worker_name as string) || undefined,
      targetType: (r.target_type as TelemetryTargetType) || undefined,
      bytesIn: Number(r.bytes_in || 0),
      bytesOut: Number(r.bytes_out || 0),
      versionId: (r.version_id as string) || undefined,
      environment: (r.environment as string) || undefined,
      clientIpHash: (r.client_ip_hash as string) || undefined,
      cacheStatus: (r.cache_status as string) || undefined,
      securityRuleId: (r.security_rule_id as string) || undefined,
      error: (r.error as string) || undefined,
    }));
  }

  queryTimeSeries(options?: {
    range?: "1h" | "24h" | "7d" | "30d";
    fromMs?: number;
    toMs?: number;
    bucketSeconds?: number;
    projectId?: string;
    workerName?: string;
    targetType?: TelemetryTargetType;
  }): TimeSeriesResult {
    const range = options?.range || "1h";
    const nowMs = options?.toMs ?? Date.now();
    const rangeMap: Record<string, { spanMs: number; bucketSec: number }> = {
      "1h": { spanMs: 3600_000, bucketSec: 300 },
      "24h": { spanMs: 86400_000, bucketSec: 3600 },
      "7d": { spanMs: 7 * 86400_000, bucketSec: 6 * 3600 },
      "30d": { spanMs: 30 * 86400_000, bucketSec: 86400 },
    };
    const cfg = rangeMap[range] || rangeMap["1h"];
    const bucketSec = options?.bucketSeconds ?? cfg.bucketSec;
    const bucketMs = bucketSec * 1000;
    const fromMs = options?.fromMs ?? (Math.floor((nowMs - cfg.spanMs) / bucketMs) * bucketMs);
    const toMs = Math.ceil(nowMs / bucketMs) * bucketMs;

    const clauses = ["ts_ms >= ? AND ts_ms < ?"];
    const params: (string | number)[] = [fromMs, toMs];
    if (options?.projectId) { clauses.push("project_id = ?"); params.push(options.projectId); }
    if (options?.workerName) { clauses.push("worker_name = ?"); params.push(options.workerName); }
    if (options?.targetType) { clauses.push("target_type = ?"); params.push(options.targetType); }

    const rows = this.db.prepare(`
      SELECT ts_ms, status, duration_ms, bytes_in, bytes_out, error
      FROM telemetry_events
      WHERE ${clauses.join(" AND ")}
      ORDER BY ts_ms ASC
    `).all(...params) as Array<{ ts_ms: number; status: number; duration_ms: number; bytes_in: number; bytes_out: number; error: string | null }>;

    const bucketMap = new Map<number, { latencies: number[]; errors4xx: number; errors5xx: number; bytesIn: number; bytesOut: number }>();
    for (let t = fromMs; t < toMs; t += bucketMs) {
      bucketMap.set(t, { latencies: [], errors4xx: 0, errors5xx: 0, bytesIn: 0, bytesOut: 0 });
    }

    const allLatencies: number[] = [];
    let total4xx = 0;
    let total5xx = 0;

    for (const r of rows) {
      const bKey = Math.floor((r.ts_ms - fromMs) / bucketMs) * bucketMs + fromMs;
      const b = bucketMap.get(bKey);
      if (!b) continue;
      b.latencies.push(r.duration_ms);
      allLatencies.push(r.duration_ms);
      if (r.status >= 400 && r.status < 500) { b.errors4xx++; total4xx++; }
      if (r.status >= 500 || r.error) { b.errors5xx++; total5xx++; }
      b.bytesIn += r.bytes_in || 0;
      b.bytesOut += r.bytes_out || 0;
    }

    const buckets: TimeBucketPoint[] = [];
    for (const [bStart, b] of bucketMap.entries()) {
      b.latencies.sort((a, c) => a - c);
      const count = b.latencies.length;
      const sum = b.latencies.reduce((acc, v) => acc + v, 0);
      buckets.push({
        bucketStart: new Date(bStart).toISOString(),
        requests: count,
        errors4xx: b.errors4xx,
        errors5xx: b.errors5xx,
        avgLatencyMs: count ? Math.round((sum / count) * 100) / 100 : 0,
        p50LatencyMs: percentile(b.latencies, 50),
        p95LatencyMs: percentile(b.latencies, 95),
        p99LatencyMs: percentile(b.latencies, 99),
        bytesIn: b.bytesIn,
        bytesOut: b.bytesOut,
      });
    }

    allLatencies.sort((a, b) => a - b);
    return {
      range,
      bucketSeconds: bucketSec,
      from: new Date(fromMs).toISOString(),
      to: new Date(toMs).toISOString(),
      totalRequests: rows.length,
      errors4xx: total4xx,
      errors5xx: total5xx,
      p50LatencyMs: percentile(allLatencies, 50),
      p95LatencyMs: percentile(allLatencies, 95),
      p99LatencyMs: percentile(allLatencies, 99),
      buckets,
    };
  }

  summarize(projectId?: string): {
    totalRequests: number;
    errorCount: number;
    errors4xx: number;
    errors5xx: number;
    avgLatencyMs: number;
    p95LatencyMs: number;
    p99LatencyMs: number;
    droppedEvents: number;
    statusDistribution: Record<string, number>;
  } {
    const events = this.recent(5000, projectId);
    if (events.length === 0) {
      return {
        totalRequests: projectId ? 0 : this.getCounter("http_requests_total"),
        errorCount: projectId ? 0 : this.getCounter("http_errors_total"),
        errors4xx: projectId ? 0 : this.getCounter("http_errors_4xx_total"),
        errors5xx: projectId ? 0 : this.getCounter("http_errors_5xx_total"),
        avgLatencyMs: 0,
        p95LatencyMs: 0,
        p99LatencyMs: 0,
        droppedEvents: this.droppedEvents,
        statusDistribution: {},
      };
    }
    let errorCount = 0;
    let errors4xx = 0;
    let errors5xx = 0;
    let totalMs = 0;
    const dist: Record<string, number> = {};
    const latencies: number[] = [];

    for (const e of events) {
      if (e.status >= 400 || e.error) errorCount++;
      if (e.status >= 400 && e.status < 500) errors4xx++;
      if (e.status >= 500 || e.error) errors5xx++;
      totalMs += e.durationMs;
      latencies.push(e.durationMs);
      const bucket = `${Math.floor(e.status / 100)}xx`;
      dist[bucket] = (dist[bucket] || 0) + 1;
    }
    latencies.sort((a, b) => a - b);

    return {
      totalRequests: projectId ? events.length : Math.max(events.length, this.getCounter("http_requests_total")),
      errorCount: projectId ? errorCount : Math.max(errorCount, this.getCounter("http_errors_total")),
      errors4xx: projectId ? errors4xx : Math.max(errors4xx, this.getCounter("http_errors_4xx_total")),
      errors5xx: projectId ? errors5xx : Math.max(errors5xx, this.getCounter("http_errors_5xx_total")),
      avgLatencyMs: Math.round((totalMs / events.length) * 100) / 100,
      p95LatencyMs: percentile(latencies, 95),
      p99LatencyMs: percentile(latencies, 99),
      droppedEvents: this.droppedEvents,
      statusDistribution: dist,
    };
  }

  toPrometheusText(): string {
    const s = this.summarize();
    const mem = process.memoryUsage();
    const totalReq = this.getCounter("http_requests_total");
    const totalErr = this.getCounter("http_errors_total");
    const err4xx = this.getCounter("http_errors_4xx_total");
    const err5xx = this.getCounter("http_errors_5xx_total");
    const lines = [
      "# HELP v8box_http_requests_total Monotonic total recorded HTTP/Worker/Pages requests",
      "# TYPE v8box_http_requests_total counter",
      `v8box_http_requests_total ${totalReq}`,
      "# HELP v8box_http_errors_total Monotonic total recorded HTTP/Worker errors",
      "# TYPE v8box_http_errors_total counter",
      `v8box_http_errors_total ${totalErr}`,
      `v8box_http_errors_4xx_total ${err4xx}`,
      `v8box_http_errors_5xx_total ${err5xx}`,
      "# HELP v8box_http_latency_ms Request latency histogram in milliseconds",
      "# TYPE v8box_http_latency_ms histogram",
      `v8box_http_latency_ms_bucket{le="10"} ${this.getCounter("latency_le_10")}`,
      `v8box_http_latency_ms_bucket{le="50"} ${this.getCounter("latency_le_50")}`,
      `v8box_http_latency_ms_bucket{le="100"} ${this.getCounter("latency_le_100")}`,
      `v8box_http_latency_ms_bucket{le="250"} ${this.getCounter("latency_le_250")}`,
      `v8box_http_latency_ms_bucket{le="500"} ${this.getCounter("latency_le_500")}`,
      `v8box_http_latency_ms_bucket{le="1000"} ${this.getCounter("latency_le_1000")}`,
      `v8box_http_latency_ms_bucket{le="5000"} ${this.getCounter("latency_le_5000")}`,
      `v8box_http_latency_ms_bucket{le="+Inf"} ${this.getCounter("latency_le_inf")}`,
      "# HELP v8box_http_latency_avg_ms Average request latency in milliseconds",
      "# TYPE v8box_http_latency_avg_ms gauge",
      `v8box_http_latency_avg_ms ${s.avgLatencyMs}`,
      "# HELP v8box_http_latency_p95_ms P95 request latency in milliseconds",
      "# TYPE v8box_http_latency_p95_ms gauge",
      `v8box_http_latency_p95_ms ${s.p95LatencyMs}`,
      "# HELP v8box_telemetry_dropped_total Dropped telemetry events due to backpressure/storage errors",
      "# TYPE v8box_telemetry_dropped_total counter",
      `v8box_telemetry_dropped_total ${this.droppedEvents}`,
      "# HELP v8box_process_rss_bytes Process resident set size in bytes",
      "# TYPE v8box_process_rss_bytes gauge",
      `v8box_process_rss_bytes ${mem.rss}`,
    ];
    return lines.join("\n") + "\n";
  }

  close(): void {
    try { this.db.close(); } catch { /* ignore */ }
  }
}
