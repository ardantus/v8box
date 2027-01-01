import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export type VectorMetric = "cosine" | "euclidean" | "dot";

export interface VectorIndexMeta {
  projectId: string;
  name: string;
  dimensions: number;
  metric: VectorMetric;
  engine: "lite_exact_search";
  createdAt: string;
}

export interface VectorRecord {
  id: string;
  values: number[];
  namespace?: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface VectorQueryMatch {
  id: string;
  score: number;
  namespace?: string;
  metadata?: Record<string, string | number | boolean>;
}

function similarity(a: number[], b: number[], metric: VectorMetric): number {
  if (metric === "dot") {
    let s = 0;
    for (let i = 0; i < a.length; i++) s += a[i] * b[i];
    return s;
  }
  if (metric === "euclidean") {
    let s = 0;
    for (let i = 0; i < a.length; i++) {
      const d = a[i] - b[i];
      s += d * d;
    }
    return -Math.sqrt(s); // higher is closer
  }
  // cosine
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  if (normA === 0 || normB === 0) return 0;
  return dot / (Math.sqrt(normA) * Math.sqrt(normB));
}

/**
 * M08: Durable SQLite-backed Vector Index (Lite exact search — explicitly labeled).
 * Enforces project isolation, namespace isolation, dimension validation, and metadata filtering.
 */
export class VectorIndexStore {
  private db: DatabaseSync;

  constructor(dbPath = "./storage/vectors.sqlite") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS vector_indexes (
        project_id TEXT NOT NULL,
        name TEXT NOT NULL,
        dimensions INTEGER NOT NULL,
        metric TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (project_id, name)
      );
      CREATE TABLE IF NOT EXISTS vector_records (
        project_id TEXT NOT NULL,
        index_name TEXT NOT NULL,
        namespace TEXT NOT NULL DEFAULT '',
        id TEXT NOT NULL,
        values_json TEXT NOT NULL,
        metadata_json TEXT,
        PRIMARY KEY (project_id, index_name, namespace, id)
      );
    `);
  }

  createIndex(projectId: string, name: string, dimensions: number, metric: VectorMetric = "cosine"): VectorIndexMeta {
    if (!Number.isInteger(dimensions) || dimensions < 1 || dimensions > 4096) {
      throw new Error("Vector dimensions must be an integer between 1 and 4096");
    }
    const createdAt = new Date().toISOString();
    this.db.prepare(`
      INSERT OR IGNORE INTO vector_indexes (project_id, name, dimensions, metric, created_at)
      VALUES (?, ?, ?, ?, ?)
    `).run(projectId, name, dimensions, metric, createdAt);
    return { projectId, name, dimensions, metric, engine: "lite_exact_search", createdAt };
  }

  getIndex(projectId: string, name: string): VectorIndexMeta | null {
    const row = this.db.prepare("SELECT * FROM vector_indexes WHERE project_id = ? AND name = ?").get(projectId, name) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      projectId: row.project_id as string,
      name: row.name as string,
      dimensions: Number(row.dimensions),
      metric: row.metric as VectorMetric,
      engine: "lite_exact_search",
      createdAt: row.created_at as string,
    };
  }

  upsert(projectId: string, indexName: string, records: VectorRecord[]): number {
    const idx = this.getIndex(projectId, indexName);
    if (!idx) throw new Error(`Vector index not found: ${indexName}`);
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO vector_records (project_id, index_name, namespace, id, values_json, metadata_json)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const r of records) {
      if (!Array.isArray(r.values) || r.values.length !== idx.dimensions || r.values.some((v) => typeof v !== "number" || !Number.isFinite(v))) {
        throw new Error(`Vector ${r.id} dimension mismatch: expected ${idx.dimensions}`);
      }
      stmt.run(projectId, indexName, r.namespace || "", r.id, JSON.stringify(r.values), r.metadata ? JSON.stringify(r.metadata) : null);
    }
    return records.length;
  }

  query(
    projectId: string,
    indexName: string,
    vector: number[],
    options?: { topK?: number; namespace?: string; filter?: Record<string, string | number | boolean> },
  ): VectorQueryMatch[] {
    const idx = this.getIndex(projectId, indexName);
    if (!idx) throw new Error(`Vector index not found: ${indexName}`);
    if (vector.length !== idx.dimensions) {
      throw new Error(`Query vector dimension mismatch: expected ${idx.dimensions}`);
    }
    const ns = options?.namespace || "";
    const topK = Math.min(100, Math.max(1, options?.topK ?? 5));
    const rows = this.db.prepare(
      "SELECT id, values_json, metadata_json FROM vector_records WHERE project_id = ? AND index_name = ? AND namespace = ?",
    ).all(projectId, indexName, ns) as Array<{ id: string; values_json: string; metadata_json: string | null }>;

    const matches: VectorQueryMatch[] = [];
    for (const r of rows) {
      const meta = r.metadata_json ? (JSON.parse(r.metadata_json) as Record<string, string | number | boolean>) : undefined;
      if (options?.filter) {
        let ok = true;
        for (const [k, v] of Object.entries(options.filter)) {
          if (!meta || meta[k] !== v) { ok = false; break; }
        }
        if (!ok) continue;
      }
      const vals = JSON.parse(r.values_json) as number[];
      matches.push({
        id: r.id,
        score: Math.round(similarity(vector, vals, idx.metric) * 1e6) / 1e6,
        namespace: ns || undefined,
        metadata: meta,
      });
    }
    matches.sort((a, b) => b.score - a.score);
    return matches.slice(0, topK);
  }

  deleteByIds(projectId: string, indexName: string, ids: string[], namespace = ""): number {
    const stmt = this.db.prepare("DELETE FROM vector_records WHERE project_id = ? AND index_name = ? AND namespace = ? AND id = ?");
    let deleted = 0;
    for (const id of ids) {
      deleted += Number(stmt.run(projectId, indexName, namespace, id).changes);
    }
    return deleted;
  }

  close(): void {
    try { this.db.close(); } catch { /* ignore */ }
  }
}

export interface AdvancedCapabilities {
  containers: { status: "ready" | "NOT_CONFIGURED"; detail: string };
  browserRendering: { status: "ready" | "NOT_CONFIGURED"; detail: string };
  vectorDatabase: { status: "ready"; engine: "lite_exact_search" };
}

export function detectAdvancedCapabilities(): AdvancedCapabilities {
  const hasDocker = fs.existsSync("/var/run/docker.sock");
  const hasChromium = ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"].some((p) => fs.existsSync(p));
  return {
    containers: hasDocker
      ? { status: "ready", detail: "Container daemon socket detected (isolated runner required)" }
      : { status: "NOT_CONFIGURED", detail: "No container daemon configured on host" },
    browserRendering: hasChromium
      ? { status: "ready", detail: "Chromium binary detected" }
      : { status: "NOT_CONFIGURED", detail: "Chromium/Playwright binary not installed; HTTP Fetch remains available" },
    vectorDatabase: { status: "ready", engine: "lite_exact_search" },
  };
}
