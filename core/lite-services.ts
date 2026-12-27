import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import { KVStore } from "./kv.ts";
import { LocalR2Bucket } from "./r2.ts";

/** Explicit single-node Lite storage, not an automatic fallback for failed remote services. */
export class LiteSql {
  private db: DatabaseSync;
  constructor(file: string) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.db = new DatabaseSync(file);
    this.db.exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;");
  }
  async execute(input: string | { sql: string; args?: unknown[] }) {
    const sql = typeof input === "string" ? input : input.sql;
    const args = typeof input === "string" ? [] : (input.args || []);
    const stmt = this.db.prepare(sql);
    const columns = stmt.columns().map(c => c.name);
    if (columns.length) return { columns, rows: stmt.all(...args as never[]), rowsAffected: 0, lastInsertRowid: undefined };
    const result = stmt.run(...args as never[]);
    return { columns: [], rows: [], rowsAffected: Number(result.changes), lastInsertRowid: result.lastInsertRowid };
  }
  backupTo(file: string): void { this.db.prepare("VACUUM INTO ?").run(file); }
  close() { this.db.close(); }
}

export class LiteCache {
  constructor(private kv: KVStore) {}
  async get(key: string) { return this.kv.get("legacy-cache", key); }
  async set(key: string, value: string) { this.kv.put("legacy-cache", key, String(value)); return "OK"; }
  async setex(key: string, seconds: number, value: string) {
    this.kv.put("legacy-cache", key, String(value), { expirationTtl: seconds }); return "OK";
  }
  async del(key: string) { const exists = this.kv.get("legacy-cache", key) !== null; this.kv.delete("legacy-cache", key); return Number(exists); }
  async ping() { this.kv.listNamespaces(); return "PONG"; }
}

/** Legacy S3 browser command subset backed by real local bucket directories. */
export class LiteS3 {
  constructor(private root = "./storage/r2") { fs.mkdirSync(root, { recursive: true }); }
  private location(name: string) {
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(name)) throw new Error("Invalid bucket");
    return path.join(this.root, name);
  }
  private bucket(name: string) {
    const dir = this.location(name);
    if (!fs.existsSync(dir) || !fs.lstatSync(dir).isDirectory()) throw new Error("NoSuchBucket");
    return new LocalR2Bucket(name, this.root);
  }
  async send(command: { constructor: { name: string }; input: Record<string, any> }): Promise<any> {
    const p = command.input;
    switch (command.constructor.name) {
      case "ListBucketsCommand":
        return { Buckets: fs.readdirSync(this.root, { withFileTypes: true }).filter(d => d.isDirectory()).map(d => ({ Name: d.name, CreationDate: fs.statSync(path.join(this.root,d.name)).birthtime })) };
      case "CreateBucketCommand":
        fs.mkdirSync(this.location(p.Bucket), { recursive: true }); return {};
      case "DeleteBucketCommand": {
        const bucket = this.bucket(p.Bucket);
        if ((await bucket.list({ limit: 1 })).objects.length) throw new Error("BucketNotEmpty");
        fs.rmSync(this.location(p.Bucket), { recursive: true }); return {};
      }
      case "ListObjectsV2Command": {
        const bucket = this.bucket(p.Bucket);
        const all = (await bucket.list({ prefix: p.Prefix, limit: Number.MAX_SAFE_INTEGER })).objects;
        const remaining = all.filter(o => !p.ContinuationToken || o.key > p.ContinuationToken);
        const page = remaining.slice(0, Math.min(p.MaxKeys ?? 1000, 1000));
        return { Contents: page.map(o => ({ Key: o.key, Size: o.size, LastModified: new Date(o.uploaded) })), NextContinuationToken: remaining.length > page.length ? page.at(-1)?.key : undefined };
      }
      case "PutObjectCommand": {
        if (!(typeof p.Body === "string" || p.Body instanceof Uint8Array)) throw new Error("Unsupported Lite object body");
        const result = await this.bucket(p.Bucket).put(p.Key, p.Body, { contentType: p.ContentType, customMetadata: p.Metadata });
        return { ETag: result.etag };
      }
      case "GetObjectCommand": {
        const result = await this.bucket(p.Bucket).get(p.Key);
        if (!result) throw new Error("NoSuchKey");
        return { Body: Readable.from([result.body]), ContentType: result.contentType, ContentLength: result.size, ETag: result.etag, Metadata: result.customMetadata, LastModified: new Date(result.uploaded) };
      }
      case "DeleteObjectCommand": await this.bucket(p.Bucket).delete(p.Key); return {};
      case "CopyObjectCommand": {
        const [bucket, ...rest] = String(p.CopySource).replace(/^\//, "").split("/");
        const object = await this.bucket(bucket).get(decodeURIComponent(rest.join("/")));
        if (!object) throw new Error("NoSuchKey");
        await this.bucket(p.Bucket).put(p.Key, object.body, { contentType: object.contentType, customMetadata: object.customMetadata });
        return {};
      }
      default: throw new Error("Unsupported Lite S3 operation");
    }
  }
}
