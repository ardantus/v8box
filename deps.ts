import * as fs from "node:fs";
import * as fsp from "node:fs/promises";
import * as path from "node:path";
import {
  S3Client as AWSS3Client,
  ListObjectsV2Command,
  ListBucketsCommand,
  DeleteObjectCommand,
  DeleteBucketCommand,
  CopyObjectCommand,
  PutObjectCommand,
  GetObjectCommand,
  CreateBucketCommand,
} from "@aws-sdk/client-s3";
import type { S3Client as S3ClientType } from "@aws-sdk/client-s3";
import { createClient as createLibSQLClient } from "@libsql/client";
import type { Client as LibSQLClient } from "@libsql/client";

// Hono Framework
export { Hono } from "hono";
export { getCookie, setCookie, deleteCookie } from "hono/cookie";
export { serve } from "@hono/node-server";
export type { Context, Next } from "hono";

// LibSQL
export function createClient(opts: { url: string; authToken?: string }): LibSQLClient {
  let url = opts.url;
  // If no URL or local dummy docker url, default to local SQLite file
  if (!url || url === "http://localhost:8080" || url.includes("localhost:8080")) {
    url = "file:./v8box.db";
  }
  try {
    return createLibSQLClient({ ...opts, url });
  } catch (err) {
    console.warn("[V8Box] Falling back to file:./v8box.db:", err);
    return createLibSQLClient({ url: "file:./v8box.db" });
  }
}
export type { Client as LibSQLClient } from "@libsql/client";

// Redis (Valkey) In-Memory implementation with persistence across runtime
export interface RedisPipeline {
  del(key: string): RedisPipeline;
  sCard(key: string): RedisPipeline;
  exec(): Promise<Array<[Error | null, unknown]>>;
}

export interface Redis {
  connect(): Promise<void>;
  get(key: string): Promise<string | null>;
  set(key: string, value: string, opts?: { px?: number } | number): Promise<string>;
  setex(key: string, seconds: number, value: string): Promise<string>;
  del(...keys: string[]): Promise<number>;
  exists(...keys: string[]): Promise<number>;
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<number>;
  keys(pattern: string): Promise<string[]>;
  rPush(key: string, ...values: string[]): Promise<number>;
  lPop(key: string): Promise<string | null>;
  lPush(key: string, ...values: string[]): Promise<number>;
  hIncrBy(key: string, field: string, increment: number): Promise<number>;
  hGetAll(key: string): Promise<Record<string, string>>;
  sAdd(key: string, ...members: string[]): Promise<number>;
  sRem(key: string, ...members: string[]): Promise<number>;
  sMembers(key: string): Promise<string[]>;
  sCard(key: string): Promise<number>;
  multi(): RedisPipeline;
}

class InMemoryRedis implements Redis {
  private strings = new Map<string, string>();
  private lists = new Map<string, string[]>();
  private hashes = new Map<string, Map<string, string>>();
  private sets = new Map<string, Set<string>>();
  private ttls = new Map<string, number>();

  async connect(): Promise<void> {
    return;
  }

  private isExpired(key: string): boolean {
    const expireTime = this.ttls.get(key);
    if (expireTime && Date.now() > expireTime) {
      this.strings.delete(key);
      this.lists.delete(key);
      this.hashes.delete(key);
      this.sets.delete(key);
      this.ttls.delete(key);
      return true;
    }
    return false;
  }

  async get(key: string): Promise<string | null> {
    if (this.isExpired(key)) return null;
    return this.strings.get(key) ?? null;
  }

  async set(key: string, value: string, opts?: { px?: number } | number): Promise<string> {
    this.strings.set(key, String(value));
    if (typeof opts === "number") {
      this.ttls.set(key, Date.now() + opts * 1000);
    } else if (opts?.px) {
      this.ttls.set(key, Date.now() + opts.px);
    }
    return "OK";
  }

  async setex(key: string, seconds: number, value: string): Promise<string> {
    this.strings.set(key, String(value));
    this.ttls.set(key, Date.now() + seconds * 1000);
    return "OK";
  }

  async del(...keys: string[]): Promise<number> {
    let count = 0;
    for (const key of keys) {
      if (
        this.strings.delete(key) ||
        this.lists.delete(key) ||
        this.hashes.delete(key) ||
        this.sets.delete(key)
      ) {
        this.ttls.delete(key);
        count++;
      }
    }
    return count;
  }

  async exists(...keys: string[]): Promise<number> {
    let count = 0;
    for (const key of keys) {
      if (
        !this.isExpired(key) &&
        (this.strings.has(key) ||
          this.lists.has(key) ||
          this.hashes.has(key) ||
          this.sets.has(key))
      ) {
        count++;
      }
    }
    return count;
  }

  async incr(key: string): Promise<number> {
    const current = Number(this.strings.get(key) || 0);
    const next = current + 1;
    this.strings.set(key, String(next));
    return next;
  }

  async expire(key: string, seconds: number): Promise<number> {
    this.ttls.set(key, Date.now() + seconds * 1000);
    return 1;
  }

  async keys(pattern: string): Promise<string[]> {
    const allKeys = new Set<string>([
      ...this.strings.keys(),
      ...this.lists.keys(),
      ...this.hashes.keys(),
      ...this.sets.keys(),
    ]);

    const activeKeys: string[] = [];
    for (const k of allKeys) {
      if (!this.isExpired(k)) {
        activeKeys.push(k);
      }
    }

    if (pattern === "*") return activeKeys;

    // Convert Redis glob pattern to regex
    const regexPattern = "^" + pattern
      .replace(/[-[\]{}()+?.,\\^$|#\s]/g, "\\$&")
      .replace(/\*/g, ".*") + "$";
    const regex = new RegExp(regexPattern);
    return activeKeys.filter((k) => regex.test(k));
  }

  async rPush(key: string, ...values: string[]): Promise<number> {
    this.isExpired(key);
    let list = this.lists.get(key);
    if (!list) {
      list = [];
      this.lists.set(key, list);
    }
    list.push(...values.map(String));
    return list.length;
  }

  async lPop(key: string): Promise<string | null> {
    if (this.isExpired(key)) return null;
    const list = this.lists.get(key);
    if (!list || list.length === 0) return null;
    return list.shift() ?? null;
  }

  async lPush(key: string, ...values: string[]): Promise<number> {
    this.isExpired(key);
    let list = this.lists.get(key);
    if (!list) {
      list = [];
      this.lists.set(key, list);
    }
    list.unshift(...values.map(String));
    return list.length;
  }

  async hIncrBy(key: string, field: string, increment: number): Promise<number> {
    this.isExpired(key);
    let hash = this.hashes.get(key);
    if (!hash) {
      hash = new Map();
      this.hashes.set(key, hash);
    }
    const current = Number(hash.get(field) || 0);
    const next = current + increment;
    hash.set(field, String(next));
    return next;
  }

  async hGetAll(key: string): Promise<Record<string, string>> {
    if (this.isExpired(key)) return {};
    const hash = this.hashes.get(key);
    if (!hash) return {};
    return Object.fromEntries(hash.entries());
  }

  async sAdd(key: string, ...members: string[]): Promise<number> {
    this.isExpired(key);
    let set = this.sets.get(key);
    if (!set) {
      set = new Set();
      this.sets.set(key, set);
    }
    let added = 0;
    for (const m of members) {
      if (!set.has(m)) {
        set.add(m);
        added++;
      }
    }
    return added;
  }

  async sRem(key: string, ...members: string[]): Promise<number> {
    if (this.isExpired(key)) return 0;
    const set = this.sets.get(key);
    if (!set) return 0;
    let removed = 0;
    for (const m of members) {
      if (set.delete(m)) {
        removed++;
      }
    }
    return removed;
  }

  async sMembers(key: string): Promise<string[]> {
    if (this.isExpired(key)) return [];
    const set = this.sets.get(key);
    if (!set) return [];
    return Array.from(set);
  }

  async sCard(key: string): Promise<number> {
    if (this.isExpired(key)) return 0;
    const set = this.sets.get(key);
    return set ? set.size : 0;
  }

  multi(): RedisPipeline {
    const queue: Array<() => Promise<unknown>> = [];
    const pipeline: RedisPipeline = {
      del: (key: string) => {
        queue.push(() => this.del(key));
        return pipeline;
      },
      sCard: (key: string) => {
        queue.push(() => this.sCard(key));
        return pipeline;
      },
      exec: async () => {
        const results: Array<[Error | null, unknown]> = [];
        for (const op of queue) {
          try {
            const res = await op();
            results.push([null, res]);
          } catch (e) {
            results.push([e as Error, null]);
          }
        }
        return results;
      },
    };
    return pipeline;
  }
}

const defaultRedisInstance = new InMemoryRedis();

export function connect(_opts?: { hostname?: string; port?: number }): Redis {
  return defaultRedisInstance;
}

// AWS S3 with transparent local fallback
export {
  ListObjectsV2Command,
  ListBucketsCommand,
  DeleteObjectCommand,
  DeleteBucketCommand,
  CopyObjectCommand,
  PutObjectCommand,
  GetObjectCommand,
  CreateBucketCommand,
};
export type { S3Client as S3ClientType } from "@aws-sdk/client-s3";

const S3_BASE_DIR = path.resolve("./storage/s3");

export class S3Client {
  private rawClient: AWSS3Client | null = null;
  private useLocalFallback: boolean;

  constructor(opts: {
    endpoint?: string;
    region?: string;
    credentials?: { accessKeyId: string; secretAccessKey: string };
    forcePathStyle?: boolean;
  }) {
    const endpoint = opts.endpoint || "";
    // If endpoint is localhost/internal default or empty, prioritize local storage fallback
    this.useLocalFallback = !endpoint || endpoint.includes("localhost") || endpoint.includes("127.0.0.1");

    try {
      this.rawClient = new AWSS3Client(opts);
    } catch {
      this.useLocalFallback = true;
    }

    fs.mkdirSync(S3_BASE_DIR, { recursive: true });
  }

  async send(command: any): Promise<any> {
    if (!this.useLocalFallback && this.rawClient) {
      try {
        return await this.rawClient.send(command);
      } catch (err: any) {
        if (err?.code === "ECONNREFUSED" || err?.name === "TimeoutError" || String(err).includes("fetch failed")) {
          this.useLocalFallback = true;
        } else {
          throw err;
        }
      }
    }

    return await this.handleLocalCommand(command);
  }

  private async handleLocalCommand(command: any): Promise<any> {
    const name = command.constructor?.name || "";
    const input = command.input || {};

    if (name === "CreateBucketCommand") {
      const bucketPath = path.join(S3_BASE_DIR, input.Bucket);
      await fsp.mkdir(bucketPath, { recursive: true });
      return {};
    }

    if (name === "ListBucketsCommand") {
      await fsp.mkdir(S3_BASE_DIR, { recursive: true });
      const entries = await fsp.readdir(S3_BASE_DIR, { withFileTypes: true });
      const buckets = entries
        .filter((e) => e.isDirectory())
        .map((e) => ({
          Name: e.name,
          CreationDate: new Date(),
        }));
      return { Buckets: buckets };
    }

    if (name === "DeleteBucketCommand") {
      const bucketPath = path.join(S3_BASE_DIR, input.Bucket);
      await fsp.rm(bucketPath, { recursive: true, force: true });
      return {};
    }

    if (name === "ListObjectsV2Command") {
      const bucketPath = path.join(S3_BASE_DIR, input.Bucket);
      if (!fs.existsSync(bucketPath)) {
        return { Contents: [] };
      }

      const contents: Array<{ Key: string; Size: number; LastModified: Date }> = [];
      const scanDir = async (dir: string, prefix = "") => {
        const entries = await fsp.readdir(dir, { withFileTypes: true });
        for (const entry of entries) {
          const fullPath = path.join(dir, entry.name);
          const relativeKey = prefix ? `${prefix}/${entry.name}` : entry.name;
          if (entry.isDirectory()) {
            await scanDir(fullPath, relativeKey);
          } else {
            const stat = await fsp.stat(fullPath);
            contents.push({
              Key: relativeKey,
              Size: stat.size,
              LastModified: stat.mtime,
            });
          }
        }
      };

      await scanDir(bucketPath);
      return { Contents: contents };
    }

    if (name === "PutObjectCommand") {
      const bucketPath = path.join(S3_BASE_DIR, input.Bucket);
      await fsp.mkdir(bucketPath, { recursive: true });
      const filePath = path.join(bucketPath, input.Key);
      await fsp.mkdir(path.dirname(filePath), { recursive: true });

      let bodyData = input.Body;
      if (bodyData instanceof Uint8Array || Buffer.isBuffer(bodyData)) {
        await fsp.writeFile(filePath, bodyData);
      } else if (typeof bodyData === "string") {
        await fsp.writeFile(filePath, bodyData, "utf-8");
      } else {
        await fsp.writeFile(filePath, Buffer.from(bodyData || ""));
      }
      return {};
    }

    if (name === "GetObjectCommand") {
      const filePath = path.join(S3_BASE_DIR, input.Bucket, input.Key);
      if (!fs.existsSync(filePath)) {
        const err = new Error("NoSuchKey");
        (err as any).name = "NoSuchKey";
        throw err;
      }
      const data = await fsp.readFile(filePath);
      return {
        Body: data,
        ContentType: "application/octet-stream",
      };
    }

    if (name === "DeleteObjectCommand") {
      const filePath = path.join(S3_BASE_DIR, input.Bucket, input.Key);
      await fsp.rm(filePath, { force: true });
      return {};
    }

    if (name === "CopyObjectCommand") {
      const source = input.CopySource || ""; // e.g. "bucket/key"
      const [srcBucket, ...srcKeyParts] = source.split("/");
      const srcKey = decodeURIComponent(srcKeyParts.join("/"));
      const srcPath = path.join(S3_BASE_DIR, srcBucket, srcKey);
      const destPath = path.join(S3_BASE_DIR, input.Bucket, input.Key);
      await fsp.mkdir(path.dirname(destPath), { recursive: true });
      await fsp.copyFile(srcPath, destPath);
      return {};
    }

    return {};
  }
}

// JSZip
export { default as JSZip } from "jszip";

// Standard Library Replacements
export const join = path.join;
export const extname = path.extname;
export const basename = path.basename;

export async function exists(filePath: string): Promise<boolean> {
  try {
    await fsp.access(filePath);
    return true;
  } catch {
    return false;
  }
}

export async function ensureDir(dirPath: string): Promise<void> {
  await fsp.mkdir(dirPath, { recursive: true });
}
