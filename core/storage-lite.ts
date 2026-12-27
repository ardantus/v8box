import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// Portable JSON-persisted stores for Deno 1.40 + Node 24 control-plane UI CRUD

export interface KvItem {
  namespace: string;
  key: string;
  value: string;
  expiresAt?: number;
  updatedAt: string;
}

export class KvJsonStore {
  private items: KvItem[] = [];
  private filePath: string;
  constructor(filePath = "./storage/kv-store.json") {
    this.filePath = filePath;
    if (fs.existsSync(filePath)) {
      try { this.items = JSON.parse(fs.readFileSync(filePath, "utf8")); } catch { /* ignore */ }
    }
  }
  private save() {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.items, null, 2), "utf8");
  }
  put(namespace: string, key: string, value: string, ttlSec?: number) {
    const ns = namespace.trim(), k = key.trim();
    if (!ns || !k) throw new Error("Namespace and key are required");
    this.items = this.items.filter((i) => !(i.namespace === ns && i.key === k));
    this.items.push({
      namespace: ns, key: k, value,
      expiresAt: ttlSec && ttlSec > 0 ? Date.now() + ttlSec * 1000 : undefined,
      updatedAt: new Date().toISOString(),
    });
    this.save();
  }
  delete(namespace: string, key: string) {
    this.items = this.items.filter((i) => !(i.namespace === namespace && i.key === key));
    this.save();
  }
  list(): KvItem[] {
    const now = Date.now();
    return this.items.filter((i) => !i.expiresAt || i.expiresAt > now);
  }
}

export interface DoItem {
  namespace: string;
  objectId: string;
  key: string;
  value: string;
  updatedAt: string;
}

export class DoJsonStore {
  private items: DoItem[] = [];
  private filePath: string;
  constructor(filePath = "./storage/do-store.json") {
    this.filePath = filePath;
    if (fs.existsSync(filePath)) {
      try { this.items = JSON.parse(fs.readFileSync(filePath, "utf8")); } catch { /* ignore */ }
    }
  }
  private save() {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.items, null, 2), "utf8");
  }
  put(namespace: string, objectId: string, key: string, value: string) {
    const ns = namespace.trim(), oid = objectId.trim(), k = key.trim();
    if (!ns || !oid || !k) throw new Error("Namespace, objectId, and key are required");
    this.items = this.items.filter((i) => !(i.namespace === ns && i.objectId === oid && i.key === k));
    this.items.push({ namespace: ns, objectId: oid, key: k, value, updatedAt: new Date().toISOString() });
    this.save();
  }
  delete(namespace: string, objectId: string, key: string) {
    this.items = this.items.filter((i) => !(i.namespace === namespace && i.objectId === objectId && i.key === key));
    this.save();
  }
  list(): DoItem[] {
    return [...this.items];
  }
}

export interface QueueMsg {
  id: string;
  queue: string;
  body: string;
  status: "pending" | "leased" | "acked" | "dlq";
  createdAt: string;
}

export class QueueJsonStore {
  private msgs: QueueMsg[] = [];
  private filePath: string;
  constructor(filePath = "./storage/queue-store.json") {
    this.filePath = filePath;
    if (fs.existsSync(filePath)) {
      try { this.msgs = JSON.parse(fs.readFileSync(filePath, "utf8")); } catch { /* ignore */ }
    }
  }
  private save() {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.msgs, null, 2), "utf8");
  }
  enqueue(queue: string, body: string): QueueMsg {
    const q = queue.trim();
    if (!q) throw new Error("Queue name is required");
    const rec: QueueMsg = { id: crypto.randomUUID(), queue: q, body, status: "pending", createdAt: new Date().toISOString() };
    this.msgs.push(rec);
    this.save();
    return rec;
  }
  ack(id: string) {
    const m = this.msgs.find((x) => x.id === id);
    if (m) { m.status = "acked"; this.save(); }
  }
  delete(id: string) {
    this.msgs = this.msgs.filter((x) => x.id !== id);
    this.save();
  }
  list(): QueueMsg[] {
    return this.msgs.slice().reverse();
  }
}
