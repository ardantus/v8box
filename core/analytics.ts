import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";

export interface AnalyticsDataPoint {
  blobs?: string[];
  doubles?: number[];
  indexes?: string[];
}

/**
 * M06: Analytics Engine-compatible custom metric write & aggregate query store.
 */
export class AnalyticsEngineStore {
  private db: DatabaseSync;

  constructor(dbPath = "./storage/analytics.sqlite") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS analytics_points (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id TEXT NOT NULL,
        dataset TEXT NOT NULL,
        ts_ms INTEGER NOT NULL,
        index1 TEXT,
        blob1 TEXT,
        double1 REAL
      );
      CREATE INDEX IF NOT EXISTS idx_ae_proj_ds ON analytics_points(project_id, dataset, ts_ms);
    `);
  }

  writeDataPoint(projectId: string, dataset: string, point: AnalyticsDataPoint, tsMs = Date.now()): void {
    this.db.prepare(`
      INSERT INTO analytics_points (project_id, dataset, ts_ms, index1, blob1, double1)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(
      projectId,
      dataset,
      tsMs,
      point.indexes?.[0]?.slice(0, 96) ?? null,
      point.blobs?.[0]?.slice(0, 256) ?? null,
      typeof point.doubles?.[0] === "number" ? point.doubles[0] : null,
    );
  }

  aggregate(projectId: string, dataset: string): Array<{ index1: string | null; count: number; sumDouble1: number; avgDouble1: number }> {
    const rows = this.db.prepare(`
      SELECT index1, COUNT(*) as cnt, COALESCE(SUM(double1), 0) as sum_d, COALESCE(AVG(double1), 0) as avg_d
      FROM analytics_points
      WHERE project_id = ? AND dataset = ?
      GROUP BY index1
      ORDER BY cnt DESC
      LIMIT 100
    `).all(projectId, dataset) as Array<{ index1: string | null; cnt: number; sum_d: number; avg_d: number }>;
    return rows.map((r) => ({
      index1: r.index1,
      count: Number(r.cnt),
      sumDouble1: Number(r.sum_d),
      avgDouble1: Math.round(Number(r.avg_d) * 100) / 100,
    }));
  }

  close(): void {
    try { this.db.close(); } catch { /* ignore */ }
  }
}
