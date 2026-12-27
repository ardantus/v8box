import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface DurableAlarm {
  namespace: string;
  objectId: string;
  scheduledAt: number;
}

/**
 * M11: Lightweight SQLite-backed Durable Objects / Stateful Actor storage.
 * Provides per-object serialized execution, transactional KV state, namespace isolation, and alarms.
 */
export class DurableObjectStore {
  private db: DatabaseSync;
  private locks = new Map<string, Promise<unknown>>();

  constructor(filePath = "./storage/durable_objects.sqlite") {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    this.db = new DatabaseSync(filePath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS do_state (
        namespace TEXT NOT NULL,
        object_id TEXT NOT NULL,
        key TEXT NOT NULL,
        value TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (namespace, object_id, key)
      );
      CREATE TABLE IF NOT EXISTS do_alarms (
        namespace TEXT NOT NULL,
        object_id TEXT NOT NULL,
        scheduled_at INTEGER NOT NULL,
        PRIMARY KEY (namespace, object_id)
      );
    `);
  }

  importLegacy(file: string): void {
    if (!fs.existsSync(file)) return;
    this.db.exec("CREATE TABLE IF NOT EXISTS migration_markers(name TEXT PRIMARY KEY)");
    if (this.db.prepare("SELECT 1 FROM migration_markers WHERE name='do-json-v1'").get()) return;
    const entries = JSON.parse(fs.readFileSync(file,"utf8"));
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const row of entries) this.db.prepare("INSERT OR IGNORE INTO do_state(namespace,object_id,key,value,updated_at) VALUES(?,?,?,?,?)")
        .run(row.namespace,row.objectId,row.key,JSON.stringify(row.value),Date.parse(row.updatedAt)||0);
      this.db.exec("INSERT INTO migration_markers VALUES('do-json-v1'); COMMIT");
    } catch(e) { this.db.exec("ROLLBACK"); throw e; }
  }
  listEntries() {
    return (this.db.prepare("SELECT namespace,object_id,key,value,updated_at FROM do_state ORDER BY namespace,object_id,key").all() as any[]).map(r=>{
      const value=JSON.parse(r.value);
      return {namespace:r.namespace,objectId:r.object_id,key:r.key,value:typeof value==="string"?value:JSON.stringify(value),updatedAt:new Date(r.updated_at).toISOString()};
    });
  }

  /** Serialize async operations for the same (namespace, objectId) */
  async runSerialized<T>(namespace: string, objectId: string, fn: () => Promise<T> | T): Promise<T> {
    const lockKey = `${namespace}::${objectId}`;
    const prev = this.locks.get(lockKey) || Promise.resolve();
    const next = prev.then(() => fn());
    const settled = next.catch(() => {});
    this.locks.set(lockKey, settled);
    try { return await next; } finally { if (this.locks.get(lockKey) === settled) this.locks.delete(lockKey); }
  }

  put(namespace: string, objectId: string, key: string, value: unknown): void {
    this.db
      .prepare(`
        INSERT INTO do_state (namespace, object_id, key, value, updated_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(namespace, object_id, key) DO UPDATE SET
          value = excluded.value,
          updated_at = excluded.updated_at
      `)
      .run(namespace, objectId, key, JSON.stringify(value), Date.now());
  }

  get<T = unknown>(namespace: string, objectId: string, key: string): T | undefined {
    const row = this.db
      .prepare("SELECT value FROM do_state WHERE namespace = ? AND object_id = ? AND key = ?")
      .get(namespace, objectId, key) as { value: string } | undefined;
    return row ? (JSON.parse(row.value) as T) : undefined;
  }

  delete(namespace: string, objectId: string, key: string): void {
    this.db
      .prepare("DELETE FROM do_state WHERE namespace = ? AND object_id = ? AND key = ?")
      .run(namespace, objectId, key);
  }

  transaction(namespace: string, objectId: string, fn: () => void): void {
    this.db.exec("BEGIN");
    try {
      fn();
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  setAlarm(namespace: string, objectId: string, scheduledAtMs: number): void {
    this.db
      .prepare(`
        INSERT INTO do_alarms (namespace, object_id, scheduled_at)
        VALUES (?, ?, ?)
        ON CONFLICT(namespace, object_id) DO UPDATE SET scheduled_at = excluded.scheduled_at
      `)
      .run(namespace, objectId, scheduledAtMs);
  }

  getDueAlarms(nowMs = Date.now()): DurableAlarm[] {
    const rows = this.db
      .prepare("SELECT namespace, object_id, scheduled_at FROM do_alarms WHERE scheduled_at <= ?")
      .all(nowMs) as Array<{ namespace: string; object_id: string; scheduled_at: number }>;
    return rows.map((r) => ({ namespace: r.namespace, objectId: r.object_id, scheduledAt: r.scheduled_at }));
  }

  clearAlarm(namespace: string, objectId: string): void {
    this.db
      .prepare("DELETE FROM do_alarms WHERE namespace = ? AND object_id = ?")
      .run(namespace, objectId);
  }

  getAlarm(namespace:string, objectId:string):number|null {
    const row=this.db.prepare("SELECT scheduled_at FROM do_alarms WHERE namespace=? AND object_id=?").get(namespace,objectId) as {scheduled_at:number}|undefined;
    return row?.scheduled_at??null;
  }
  // Delete only the alarm that was dispatched; never remove a newly scheduled one.
  clearAlarmIf(namespace:string,objectId:string,scheduledAt:number):void {
    this.db.prepare("DELETE FROM do_alarms WHERE namespace=? AND object_id=? AND scheduled_at=?").run(namespace,objectId,scheduledAt);
  }
  listState(namespace:string,objectId:string,prefix:string,limit:number):[string,unknown][] {
    return (this.db.prepare("SELECT key,value FROM do_state WHERE namespace=? AND object_id=? AND substr(key,1,length(?))=? ORDER BY key LIMIT ?").all(namespace,objectId,prefix,prefix,limit) as {key:string,value:string}[]).map(r=>[r.key,JSON.parse(r.value)]);
  }

  listObjects(namespace?: string): Array<{ namespace: string; objectId: string; keys: number }> {
    const sql = namespace
      ? "SELECT namespace, object_id, COUNT(*) AS keys FROM do_state WHERE namespace = ? GROUP BY namespace, object_id"
      : "SELECT namespace, object_id, COUNT(*) AS keys FROM do_state GROUP BY namespace, object_id";
    const rows = (namespace ? this.db.prepare(sql).all(namespace) : this.db.prepare(sql).all()) as Array<{
      namespace: string;
      object_id: string;
      keys: number;
    }>;
    return rows.map((r) => ({ namespace: r.namespace, objectId: r.object_id, keys: Number(r.keys) }));
  }

  close(): void {
    this.db.close();
  }
}
