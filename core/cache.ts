import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";

export interface CacheEntry {
  projectId: string;
  key: string;
  status: number;
  headers: Record<string, string>;
  bodyBase64: string;
  tags: string[];
  expiresAt: number;
}

/**
 * M06: Scoped Cache API with TTL, tag-based invalidation, hit/miss metrics,
 * and refusal to cache authenticated responses by default.
 */
export class ScopedCacheStore {
  private db: DatabaseSync;
  private hits = 0;
  private misses = 0;

  constructor(dbPath = "./storage/cache.sqlite") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS cache_entries (
        project_id TEXT NOT NULL,
        cache_key TEXT NOT NULL,
        status INTEGER NOT NULL,
        headers_json TEXT NOT NULL,
        body_b64 TEXT NOT NULL,
        tags_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        PRIMARY KEY (project_id, cache_key)
      );
      CREATE INDEX IF NOT EXISTS idx_cache_exp ON cache_entries(expires_at);
    `);
  }

  put(params: {
    projectId: string;
    key: string;
    status: number;
    headers: Record<string, string>;
    body: Uint8Array;
    ttlSeconds: number;
    tags?: string[];
    allowAuthenticated?: boolean;
  }): boolean {
    const lowerHeaders = Object.fromEntries(Object.entries(params.headers).map(([k, v]) => [k.toLowerCase(), v]));
    const cc = lowerHeaders["cache-control"] || "";
    if (cc.includes("no-store") || cc.includes("private")) return false;
    if (!params.allowAuthenticated && (lowerHeaders["set-cookie"] || lowerHeaders["authorization"])) return false;

    const expiresAt = Date.now() + Math.max(1, params.ttlSeconds) * 1000;
    const bodyBase64 = Buffer.from(params.body).toString("base64");
    this.db.prepare(`
      INSERT OR REPLACE INTO cache_entries (project_id, cache_key, status, headers_json, body_b64, tags_json, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      params.projectId,
      params.key,
      params.status,
      JSON.stringify(params.headers),
      bodyBase64,
      JSON.stringify(params.tags || []),
      expiresAt,
    );
    return true;
  }

  match(projectId: string, key: string, nowMs = Date.now()): (CacheEntry & { body: Uint8Array }) | null {
    const row = this.db.prepare(
      "SELECT status, headers_json, body_b64, tags_json, expires_at FROM cache_entries WHERE project_id = ? AND cache_key = ?",
    ).get(projectId, key) as { status: number; headers_json: string; body_b64: string; tags_json: string; expires_at: number } | undefined;

    if (!row || row.expires_at <= nowMs) {
      if (row) this.delete(projectId, key);
      this.misses++;
      return null;
    }
    this.hits++;
    return {
      projectId,
      key,
      status: row.status,
      headers: JSON.parse(row.headers_json),
      bodyBase64: row.body_b64,
      body: new Uint8Array(Buffer.from(row.body_b64, "base64")),
      tags: JSON.parse(row.tags_json),
      expiresAt: row.expires_at,
    };
  }

  delete(projectId: string, key: string): boolean {
    const res = this.db.prepare("DELETE FROM cache_entries WHERE project_id = ? AND cache_key = ?").run(projectId, key);
    return Number(res.changes) > 0;
  }

  purgeTag(projectId: string, tag: string): number {
    const rows = this.db.prepare("SELECT cache_key, tags_json FROM cache_entries WHERE project_id = ?").all(projectId) as Array<{ cache_key: string; tags_json: string }>;
    let purged = 0;
    for (const r of rows) {
      const tags = JSON.parse(r.tags_json) as string[];
      if (tags.includes(tag)) {
        this.delete(projectId, r.cache_key);
        purged++;
      }
    }
    return purged;
  }

  purgeProject(projectId: string): number {
    const res = this.db.prepare("DELETE FROM cache_entries WHERE project_id = ?").run(projectId);
    return Number(res.changes);
  }

  metrics(): { hits: number; misses: number } {
    return { hits: this.hits, misses: this.misses };
  }

  close(): void {
    try { this.db.close(); } catch { /* ignore */ }
  }
}
