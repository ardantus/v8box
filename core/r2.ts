import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface R2ObjectMeta {
  key: string;
  size: number;
  etag: string;
  contentType: string;
  uploaded: string;
  customMetadata?: Record<string, string>;
}

export interface R2GetResult extends R2ObjectMeta {
  body: Buffer;
}

export class LocalR2Bucket {
  readonly name: string;
  private rootDir: string;
  private maxObjectBytes: number;

  constructor(name: string, baseDir = "./storage/r2", maxObjectBytes = 50 * 1024 * 1024) {
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(name)) {
      throw new Error(`Invalid R2 bucket name: ${name}`);
    }
    this.name = name;
    this.rootDir = path.resolve(baseDir, name);
    this.maxObjectBytes = maxObjectBytes;
    fs.mkdirSync(this.rootDir, { recursive: true });
  }

  private resolveSafePath(key: string): string {
    const clean = key.replace(/^\/+/, "");
    if (!clean || clean.includes("\0")) throw new Error("Invalid object key");
    const target = path.resolve(this.rootDir, clean);
    if (!target.startsWith(this.rootDir + path.sep)) {
      throw new Error(`Path traversal blocked for key: ${key}`);
    }
    // Keep local object storage inside its real bucket, including metadata.
    if (fs.lstatSync(this.rootDir).isSymbolicLink()) throw Error("Unsafe bucket");
    const rejectLink=(filename:string)=>{try{if(fs.lstatSync(filename).isSymbolicLink())throw Error("Unsafe object path");}catch(e:any){if(e.code!=="ENOENT")throw e;}};
    let cursor=this.rootDir;
    for(const part of path.relative(this.rootDir,target).split(path.sep)){
      cursor=path.join(cursor,part);
      rejectLink(cursor);
    }
    const meta=target+".v8meta.json";
    rejectLink(meta);
    return target;
  }

  private metaPath(objPath: string): string {
    return `${objPath}.v8meta.json`;
  }

  async put(
    key: string,
    value: Buffer | Uint8Array | string,
    options?: { contentType?: string; customMetadata?: Record<string, string> },
  ): Promise<R2ObjectMeta> {
    const buf = typeof value === "string" ? Buffer.from(value, "utf8") : Buffer.from(value);
    if (buf.length > this.maxObjectBytes) {
      throw new Error(`Object exceeds quota (${this.maxObjectBytes} bytes)`);
    }
    const target = this.resolveSafePath(key);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, buf);

    const meta: R2ObjectMeta = {
      key,
      size: buf.length,
      etag: crypto.createHash("sha256").update(buf).digest("hex").slice(0, 32),
      contentType: options?.contentType || "application/octet-stream",
      uploaded: new Date().toISOString(),
      customMetadata: options?.customMetadata,
    };
    fs.writeFileSync(this.metaPath(target), JSON.stringify(meta), "utf8");
    return meta;
  }

  async head(key: string): Promise<R2ObjectMeta | null> {
    const target = this.resolveSafePath(key);
    if (!fs.existsSync(target)) return null;
    const mp = this.metaPath(target);
    if (fs.existsSync(mp)) {
      return JSON.parse(fs.readFileSync(mp, "utf8")) as R2ObjectMeta;
    }
    const stat = fs.statSync(target);
    return {
      key,
      size: stat.size,
      etag: "",
      contentType: "application/octet-stream",
      uploaded: stat.mtime.toISOString(),
    };
  }

  async get(key: string): Promise<R2GetResult | null> {
    const meta = await this.head(key);
    if (!meta) return null;
    const target = this.resolveSafePath(key);
    return { ...meta, body: fs.readFileSync(target) };
  }

  async delete(key: string): Promise<void> {
    const target = this.resolveSafePath(key);
    if (fs.existsSync(target)) fs.rmSync(target, { force: true });
    const mp = this.metaPath(target);
    if (fs.existsSync(mp)) fs.rmSync(mp, { force: true });
  }

  async list(options?: { prefix?: string; limit?: number }): Promise<{ objects: R2ObjectMeta[]; truncated: boolean }> {
    const prefix = options?.prefix || "";
    const limit = options?.limit ?? 1000;
    const objects: R2ObjectMeta[] = [];

    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if(entry.isSymbolicLink())continue;
        if (entry.isDirectory()) {
          walk(full);
        } else if (!entry.name.endsWith(".v8meta.json")) {
          const rel = path.relative(this.rootDir, full).replaceAll(path.sep, "/");
          if (rel.startsWith(prefix)) {
            const mp = this.metaPath(full);
            if (fs.existsSync(mp)&&!fs.lstatSync(mp).isSymbolicLink()) {
              objects.push(JSON.parse(fs.readFileSync(mp, "utf8")) as R2ObjectMeta);
            } else {
              const stat = fs.statSync(full);
              objects.push({
                key: rel,
                size: stat.size,
                etag: "",
                contentType: "application/octet-stream",
                uploaded: stat.mtime.toISOString(),
              });
            }
          }
        }
      }
    };

    if (fs.existsSync(this.rootDir)) walk(this.rootDir);
    objects.sort((a, b) => a.key.localeCompare(b.key));
    const truncated = objects.length > limit;
    return { objects: objects.slice(0, limit), truncated };
  }
}
