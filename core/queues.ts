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
        created_at INTEGER NOT NULL
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_idemp
        ON queue_messages(queue, idempotency_key)
        WHERE idempotency_key IS NOT NULL;
    `);
  }

  enqueue(
    queue: string,
    body: unknown,
    options?: { delaySec?: number; maxRetries?: number; idempotencyKey?: string },
  ): string {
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

    // Reclaim expired leases (crash recovery)
    this.db
      .prepare("UPDATE queue_messages SET status = 'pending' WHERE queue = ? AND status = 'leased' AND visible_at <= ?")
      .run(queue, now);

    const rows = this.db
      .prepare(`
        SELECT id, queue, body, attempts, max_retries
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
      }>;

    const leased: QueueMessage[] = [];
    const leaseUntil = now + leaseMs;
    const update = this.db.prepare(
      "UPDATE queue_messages SET status = 'leased', attempts = attempts + 1, visible_at = ? WHERE id = ?",
    );

    for (const row of rows) {
      update.run(leaseUntil, row.id);
      leased.push({
        id: row.id,
        queue: row.queue,
        body: JSON.parse(row.body),
        attempts: row.attempts + 1,
        maxRetries: row.max_retries,
        status: "leased",
      });
    }
    return leased;
  }

  ack(id: string): void {
    this.db.prepare("UPDATE queue_messages SET status = 'acked' WHERE id = ?").run(id);
  }

  nack(id: string, backoffMs = 1000): "requeued" | "dlq" {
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
