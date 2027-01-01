import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface QueueMessage {
  id: string;
  queue: string;
  body: unknown;
  attempts: number;
  maxRetries: number;
  status: "pending" | "leased" | "acked" | "dlq";
  leaseToken?: string;
  createdAt?: number;
}

export class DurableQueueStore {
  private db: DatabaseSync;

  constructor(filePath = "./storage/queues.sqlite") {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    this.db = new DatabaseSync(filePath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS queue_messages (
        id TEXT PRIMARY KEY,
        queue TEXT NOT NULL,
        body TEXT NOT NULL,
        idempotency_key TEXT,
        status TEXT NOT NULL DEFAULT 'pending',
        attempts INTEGER NOT NULL DEFAULT 0,
        max_retries INTEGER NOT NULL DEFAULT 3,
        visible_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        lease_token TEXT
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_idemp
        ON queue_messages(queue, idempotency_key)
        WHERE idempotency_key IS NOT NULL;
    `);
    if (!(this.db.prepare("PRAGMA table_info(queue_messages)").all() as {name:string}[]).some(c=>c.name==="lease_token")) this.db.exec("ALTER TABLE queue_messages ADD COLUMN lease_token TEXT");
  }

  importLegacy(file: string): void {
    if (!fs.existsSync(file)) return;
    this.db.exec("CREATE TABLE IF NOT EXISTS migration_markers(name TEXT PRIMARY KEY)");
    if (this.db.prepare("SELECT 1 FROM migration_markers WHERE name='queue-json-v1'").get()) return;
    const entries = JSON.parse(fs.readFileSync(file,"utf8"));
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const row of entries) this.db.prepare("INSERT OR IGNORE INTO queue_messages(id,queue,body,status,visible_at,created_at) VALUES(?,?,?,?,?,?)")
        .run(row.id,row.queue,JSON.stringify(row.body),["pending","acked","dlq"].includes(row.status)?row.status:"pending",Date.now(),Date.parse(row.createdAt)||Date.now());
      this.db.exec("INSERT INTO migration_markers VALUES('queue-json-v1'); COMMIT");
    } catch(e) { this.db.exec("ROLLBACK"); throw e; }
  }
  listEntries() {
    return (this.db.prepare("SELECT id,queue,body,status,created_at FROM queue_messages ORDER BY created_at DESC").all() as any[]).map(r=>{
      const body=JSON.parse(r.body);
      return {id:r.id,queue:r.queue,body:typeof body==="string"?body:JSON.stringify(body),status:r.status,createdAt:new Date(r.created_at).toISOString()};
    });
  }
  delete(id: string, force = false): boolean {
    const sql = force ? "DELETE FROM queue_messages WHERE id=?" : "DELETE FROM queue_messages WHERE id=? AND status!='leased'";
    return Number(this.db.prepare(sql).run(id).changes) > 0;
  }
  private ownsLease(id: string, token: string): boolean {
    return !!this.db.prepare("SELECT 1 FROM queue_messages WHERE id=? AND status='leased' AND lease_token=? AND visible_at>?").get(id,token,Date.now());
  }

  enqueue(
    queue: string,
    body: unknown,
    options?: { delaySec?: number; maxRetries?: number; idempotencyKey?: string },
  ): string {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(queue)) throw new Error("Invalid queue name");
    if (options?.maxRetries !== undefined && (!Number.isInteger(options.maxRetries) || options.maxRetries < 1 || options.maxRetries > 20)) throw new Error("Invalid retry count");
    if (options?.delaySec !== undefined && (!Number.isFinite(options.delaySec) || options.delaySec < 0 || options.delaySec > 86400)) throw new Error("Invalid message delay");
    const now = Date.now();
    const visibleAt = now + (options?.delaySec || 0) * 1000;
    const id = crypto.randomUUID();

    if (options?.idempotencyKey) {
      const existing = this.db
        .prepare("SELECT id FROM queue_messages WHERE queue = ? AND idempotency_key = ?")
        .get(queue, options.idempotencyKey) as { id: string } | undefined;
      if (existing) return existing.id;
    }

    this.db
      .prepare(`
        INSERT INTO queue_messages (id, queue, body, idempotency_key, status, attempts, max_retries, visible_at, created_at)
        VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?)
      `)
      .run(
        id,
        queue,
        JSON.stringify(body),
        options?.idempotencyKey ?? null,
        options?.maxRetries ?? 3,
        visibleAt,
        now,
      );
    return id;
  }

  pull(queue: string, options?: { batchSize?: number; leaseMs?: number }): QueueMessage[] {
    const now = Date.now();
    const batchSize = options?.batchSize ?? 10;
    const leaseMs = options?.leaseMs ?? 30_000;

    if (!Number.isInteger(batchSize) || batchSize < 1 || batchSize > 100 || !Number.isInteger(leaseMs) || leaseMs < 1 || leaseMs > 300000) throw new Error("Invalid lease parameters");
    this.db.exec("BEGIN IMMEDIATE");
    try {
    // Reclaim expired leases (crash recovery), exhausting retry budget to DLQ.
    this.db.prepare("UPDATE queue_messages SET status='dlq',lease_token=NULL WHERE queue=? AND status='leased' AND visible_at<=? AND attempts>=max_retries").run(queue,now);
    this.db
      .prepare("UPDATE queue_messages SET status = 'pending' WHERE queue = ? AND status = 'leased' AND visible_at <= ?")
      .run(queue, now);

    const rows = this.db
      .prepare(`
        SELECT id, queue, body, attempts, max_retries, created_at
        FROM queue_messages
        WHERE queue = ? AND status = 'pending' AND visible_at <= ?
        ORDER BY created_at ASC
        LIMIT ?
      `)
      .all(queue, now, batchSize) as Array<{
        id: string;
        queue: string;
        body: string;
        attempts: number;
        max_retries: number;
        created_at: number;
      }>;

    const leased: QueueMessage[] = [];
    const leaseUntil = now + leaseMs;
    const update = this.db.prepare(
      "UPDATE queue_messages SET status = 'leased', attempts = attempts + 1, visible_at = ?, lease_token = ? WHERE id = ?",
    );

    for (const row of rows) {
      const leaseToken = crypto.randomUUID();
      update.run(leaseUntil, leaseToken, row.id);
      leased.push({
        id: row.id,
        queue: row.queue,
        body: JSON.parse(row.body),
        attempts: row.attempts + 1,
        maxRetries: row.max_retries,
        status: "leased", leaseToken, createdAt:row.created_at,
      });
    }
    this.db.exec("COMMIT");
    return leased;
    } catch(e) { this.db.exec("ROLLBACK"); throw e; }
  }

  ack(id: string, leaseToken?: string): void {
    if (leaseToken !== undefined && !this.ownsLease(id,leaseToken)) throw new Error("Invalid or expired lease");
    this.db.prepare("UPDATE queue_messages SET status = 'acked',lease_token=NULL WHERE id = ? AND status='leased'").run(id);
  }

  nack(id: string, backoffMs = 1000, leaseToken?: string): "requeued" | "dlq" {
    if (leaseToken !== undefined && !this.ownsLease(id,leaseToken)) throw new Error("Invalid or expired lease");
    const row = this.db
      .prepare("SELECT attempts, max_retries FROM queue_messages WHERE id = ?")
      .get(id) as { attempts: number; max_retries: number } | undefined;
    if (!row) return "dlq";

    if (row.attempts >= row.max_retries) {
      this.db.prepare("UPDATE queue_messages SET status = 'dlq' WHERE id = ?").run(id);
      return "dlq";
    }

    const nextVisible = Date.now() + backoffMs * Math.pow(2, Math.max(0, row.attempts - 1));
    this.db
      .prepare("UPDATE queue_messages SET status = 'pending', visible_at = ? WHERE id = ?")
      .run(nextVisible, id);
    return "requeued";
  }

  stats(queue: string): { pending: number; leased: number; acked: number; dlq: number } {
    const rows = this.db
      .prepare("SELECT status, COUNT(*) AS cnt FROM queue_messages WHERE queue = ? GROUP BY status")
      .all(queue) as Array<{ status: string; cnt: number }>;
    const out = { pending: 0, leased: 0, acked: 0, dlq: 0 };
    for (const r of rows) {
      if (r.status in out) out[r.status as keyof typeof out] = Number(r.cnt);
    }
    return out;
  }

  close(): void {
    this.db.close();
  }
}
