import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface KVListItem {
  name: string;
  expiration?: number;
  metadata?: Record<string, unknown>;
}

export class KVStore {
  private db: DatabaseSync;

  constructor(filePath = "./storage/kv.sqlite") {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    this.db = new DatabaseSync(filePath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS kv_namespaces (
        name TEXT PRIMARY KEY,
        created_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS kv_entries (
        namespace TEXT NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        metadata TEXT,
        expires_at INTEGER,
        PRIMARY KEY (namespace, key)
      );
    `);
  }

  createNamespace(name: string): void {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(name)) {
      throw new Error(`Invalid KV namespace: ${name}`);
    }
    this.db
      .prepare("INSERT OR IGNORE INTO kv_namespaces (name, created_at) VALUES (?, ?)")
      .run(name, new Date().toISOString());
  }

  listNamespaces(): string[] {
    const rows = this.db.prepare("SELECT name FROM kv_namespaces ORDER BY name").all() as { name: string }[];
    return rows.map((r) => r.name);
  }

  put(
    namespace: string,
    key: string,
    value: string,
    options?: { expirationTtl?: number; metadata?: Record<string, unknown> },
  ): void {
    this.createNamespace(namespace);
    const expiresAt = options?.expirationTtl ? Date.now() + options.expirationTtl * 1000 : null;
    const meta = options?.metadata ? JSON.stringify(options.metadata) : null;
    this.db
      .prepare(`
        INSERT INTO kv_entries (namespace, key, value, metadata, expires_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(namespace, key) DO UPDATE SET
          value = excluded.value,
          metadata = excluded.metadata,
          expires_at = excluded.expires_at
      `)
      .run(namespace, key, value, meta, expiresAt);
  }

  get(namespace: string, key: string): string | null {
    const row = this.db
      .prepare("SELECT value, expires_at FROM kv_entries WHERE namespace = ? AND key = ?")
      .get(namespace, key) as { value: string; expires_at: number | null } | undefined;
    if (!row) return null;
    if (row.expires_at !== null && Date.now() >= row.expires_at) {
      this.delete(namespace, key);
      return null;
    }
    return row.value;
  }

  delete(namespace: string, key: string): void {
    this.db.prepare("DELETE FROM kv_entries WHERE namespace = ? AND key = ?").run(namespace, key);
  }

  list(namespace: string, options?: { prefix?: string; limit?: number }): KVListItem[] {
    const now = Date.now();
    this.db.prepare("DELETE FROM kv_entries WHERE expires_at IS NOT NULL AND expires_at <= ?").run(now);
    const prefix = options?.prefix || "";
    const limit = options?.limit ?? 1000;
    const rows = this.db
      .prepare("SELECT key, metadata, expires_at FROM kv_entries WHERE namespace = ? AND key LIKE ? ORDER BY key LIMIT ?")
      .all(namespace, `${prefix}%`, limit) as { key: string; metadata: string | null; expires_at: number | null }[];
    return rows.map((r) => ({
      name: r.key,
      expiration: r.expires_at ? Math.floor(r.expires_at / 1000) : undefined,
      metadata: r.metadata ? JSON.parse(r.metadata) : undefined,
    }));
  }

  close(): void {
    this.db.close();
  }
}
