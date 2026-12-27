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
        updated_at INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (namespace, key)
      );
    `);
    if (!(this.db.prepare("PRAGMA table_info(kv_entries)").all() as {name:string}[]).some(c=>c.name==="updated_at")) this.db.exec("ALTER TABLE kv_entries ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0");
  }

  /** Import old UI records once; existing SQLite entries win, old JSON remains untouched. */
  importLegacy(file: string): void {
    if (!fs.existsSync(file)) return;
    this.db.exec("CREATE TABLE IF NOT EXISTS migration_markers(name TEXT PRIMARY KEY)");
    if (this.db.prepare("SELECT 1 FROM migration_markers WHERE name='kv-json-v1'").get()) return;
    const entries = JSON.parse(fs.readFileSync(file,"utf8"));
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const row of entries) {
        if (row.expiresAt && row.expiresAt <= Date.now()) continue;
        this.db.prepare("INSERT OR IGNORE INTO kv_namespaces(name,created_at) VALUES (?,?)").run(row.namespace,row.updatedAt||new Date().toISOString());
        this.db.prepare("INSERT OR IGNORE INTO kv_entries(namespace,key,value,expires_at,updated_at) VALUES(?,?,?,?,?)")
          .run(row.namespace,row.key,String(row.value),row.expiresAt ?? null,Date.parse(row.updatedAt)||0);
      }
      this.db.exec("INSERT INTO migration_markers VALUES('kv-json-v1'); COMMIT");
    } catch(e) { this.db.exec("ROLLBACK"); throw e; }
  }

  listEntries() {
    return (this.db.prepare("SELECT namespace,key,value,expires_at,updated_at FROM kv_entries WHERE expires_at IS NULL OR expires_at > ? ORDER BY namespace,key").all(Date.now()) as any[]).map(r=>({namespace:r.namespace,key:r.key,value:r.value,expiresAt:r.expires_at??undefined,updatedAt:new Date(r.updated_at||0).toISOString()}));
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
        INSERT INTO kv_entries (namespace, key, value, metadata, expires_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(namespace, key) DO UPDATE SET
          value = excluded.value,
          metadata = excluded.metadata,
          expires_at = excluded.expires_at, updated_at = excluded.updated_at
      `)
      .run(namespace, key, value, meta, expiresAt, Date.now());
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

  listPage(namespace: string, prefix: string, cursor: string, limit: number) {
    if (!Number.isInteger(limit) || limit<1 || limit>1000 || prefix.length>512 || cursor.length>512) throw new Error("Invalid list arguments");
    const rows=this.db.prepare("SELECT key, metadata, expires_at FROM kv_entries WHERE namespace=? AND substr(key,1,length(?))=? AND key>? AND (expires_at IS NULL OR expires_at>?) ORDER BY key LIMIT ?").all(namespace,prefix,prefix,cursor,Date.now(),limit+1) as {key:string,metadata:string|null,expires_at:number|null}[];
    const keys=rows.slice(0,limit).map(r=>({name:r.key,expiration:r.expires_at?Math.floor(r.expires_at/1000):undefined,metadata:r.metadata?JSON.parse(r.metadata):undefined}));
    return {keys,list_complete:rows.length<=limit,cursor:rows.length>limit?keys.at(-1)?.name:undefined};
  }

  close(): void {
    this.db.close();
  }
}
