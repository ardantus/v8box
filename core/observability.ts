import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { redactSecrets } from "./security.ts";

export interface TelemetryEvent {
  timestamp: string;
  method: string;
  path: string;
  status: number;
  durationMs: number;
  projectId?: string;
  workerName?: string;
  error?: string;
}

/**
 * M14: Lightweight Real Observability — structured request/worker telemetry & Prometheus metrics.
 */
export class TelemetryStore {
  private filePath: string;
  private maxEvents: number;

  constructor(filePath = "./logs/telemetry.jsonl", maxEvents = 5000) {
    this.filePath = filePath;
    this.maxEvents = maxEvents;
  }

  record(event: Omit<TelemetryEvent, "timestamp">): TelemetryEvent {
    const entry: TelemetryEvent = {
      timestamp: new Date().toISOString(),
      ...event,
      error: event.error ? redactSecrets(event.error) : undefined,
    };
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.appendFileSync(this.filePath, JSON.stringify(entry) + "\n", "utf8");
    return entry;
  }

  recent(limit = 100, projectId?: string): TelemetryEvent[] {
    if (!fs.existsSync(this.filePath)) return [];
    const lines = fs.readFileSync(this.filePath, "utf8").split("\n").filter(Boolean);
    const parsed = lines.slice(-this.maxEvents).map((l) => JSON.parse(l) as TelemetryEvent);
    const filtered = projectId ? parsed.filter((e) => e.projectId === projectId) : parsed;
    return filtered.slice(-limit).reverse();
  }

  summarize(): {
    totalRequests: number;
    errorCount: number;
    avgLatencyMs: number;
    statusDistribution: Record<string, number>;
  } {
    const events = this.recent(this.maxEvents);
    if (events.length === 0) {
      return { totalRequests: 0, errorCount: 0, avgLatencyMs: 0, statusDistribution: {} };
    }
    let errorCount = 0;
    let totalMs = 0;
    const dist: Record<string, number> = {};

    for (const e of events) {
      if (e.status >= 400 || e.error) errorCount++;
      totalMs += e.durationMs;
      const bucket = `${Math.floor(e.status / 100)}xx`;
      dist[bucket] = (dist[bucket] || 0) + 1;
    }

    return {
      totalRequests: events.length,
      errorCount,
      avgLatencyMs: Math.round((totalMs / events.length) * 100) / 100,
      statusDistribution: dist,
    };
  }

  toPrometheusText(): string {
    const s = this.summarize();
    const mem = process.memoryUsage();
    return [
      "# HELP v8box_http_requests_total Total recorded HTTP/Worker requests",
      "# TYPE v8box_http_requests_total counter",
      `v8box_http_requests_total ${s.totalRequests}`,
      "# HELP v8box_http_errors_total Total recorded HTTP/Worker errors",
      "# TYPE v8box_http_errors_total counter",
      `v8box_http_errors_total ${s.errorCount}`,
      "# HELP v8box_http_latency_avg_ms Average request latency in milliseconds",
      "# TYPE v8box_http_latency_avg_ms gauge",
      `v8box_http_latency_avg_ms ${s.avgLatencyMs}`,
      "# HELP v8box_process_rss_bytes Process resident set size in bytes",
      "# TYPE v8box_process_rss_bytes gauge",
      `v8box_process_rss_bytes ${mem.rss}`,
    ].join("\n") + "\n";
  }
}
