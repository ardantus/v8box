import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type EnvironmentName = "development" | "staging" | "production";

export interface EncryptedSecretRecord {
  projectId: string;
  environment: EnvironmentName;
  key: string;
  iv: string;
  tag: string;
  ciphertext: string;
  version: number;
  updatedAt: string;
}

export interface RouteRecord {
  id: string;
  projectId: string;
  hostname: string;
  pattern: string;
  targetType: "worker" | "pages";
  targetName: string;
  tlsMode: "local" | "caddy-auto" | "caddy-internal" | "cloudflare";
  createdAt: string;
}

/**
 * M12: AES-256-GCM Encrypted Secrets Store + Environment & Custom Domain Routing Registry.
 */
export class SecretStore {
  private keyBuf: Buffer;
  private filePath: string;
  private secrets = new Map<string, EncryptedSecretRecord>();

  constructor(masterKey: string, filePath = "./storage/secrets.enc.json") {
    this.keyBuf = crypto.createHash("sha256").update(masterKey || "v8box-dev-master-key").digest();
    this.filePath = filePath;
    this.load();
  }

  private mapKey(projectId: string, env: EnvironmentName, key: string): string {
    return `${projectId}::${env}::${key}`;
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as EncryptedSecretRecord[];
      for (const r of raw) {
        if (r && r.projectId && r.key) {
          this.secrets.set(this.mapKey(r.projectId, r.environment, r.key), r);
        }
      }
    } catch {
      // Ignore corrupt file
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.secrets.values()), null, 2), "utf8");
  }

  put(projectId: string, environment: EnvironmentName, key: string, plaintextValue: string): { key: string; version: number } {
    if (!/^[A-Z_][A-Z0-9_]*$/i.test(key)) throw new Error(`Invalid secret key: ${key}`);
    const mk = this.mapKey(projectId, environment, key);
    const prev = this.secrets.get(mk);
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.keyBuf, iv);
    const encrypted = Buffer.concat([cipher.update(plaintextValue, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();

    const record: EncryptedSecretRecord = {
      projectId,
      environment,
      key,
      iv: iv.toString("hex"),
      tag: tag.toString("hex"),
      ciphertext: encrypted.toString("hex"),
      version: (prev?.version || 0) + 1,
      updatedAt: new Date().toISOString(),
    };
    this.secrets.set(mk, record);
    this.save();
    return { key, version: record.version };
  }

  /** Runtime-only decryption; never expose in ordinary list APIs */
  decryptForRuntime(projectId: string, environment: EnvironmentName, key: string): string | null {
    const rec = this.secrets.get(this.mapKey(projectId, environment, key));
    if (!rec) return null;
    const decipher = crypto.createDecipheriv("aes-256-gcm", this.keyBuf, Buffer.from(rec.iv, "hex"));
    decipher.setAuthTag(Buffer.from(rec.tag, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(rec.ciphertext, "hex")),
      decipher.final(),
    ]);
    return decrypted.toString("utf8");
  }

  /** Masked list safe for UI and API responses */
  listMasked(projectId?: string, environment?: EnvironmentName): Array<{
    projectId: string;
    environment: EnvironmentName;
    key: string;
    version: number;
    updatedAt: string;
    maskedValue: string;
  }> {
    return Array.from(this.secrets.values())
      .filter((r) => (!projectId || r.projectId === projectId) && (!environment || r.environment === environment))
      .map((r) => ({
        projectId: r.projectId,
        environment: r.environment,
        key: r.key,
        version: r.version,
        updatedAt: r.updatedAt,
        maskedValue: "••••••••",
      }));
  }

  delete(projectId: string, environment: EnvironmentName, key: string): boolean {
    const ok = this.secrets.delete(this.mapKey(projectId, environment, key));
    if (ok) this.save();
    return ok;
  }
}

export class RouteRegistry {
  private routes = new Map<string, RouteRecord>();
  private filePath: string;

  constructor(filePath = "./storage/routes.json") {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as RouteRecord[];
      for (const r of raw) if (r?.id) this.routes.set(r.id, r);
    } catch {
      // Ignore
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.routes.values()), null, 2), "utf8");
  }

  add(input: Omit<RouteRecord, "id" | "createdAt">): RouteRecord {
    if (input.hostname.length>253 || !input.hostname.includes(".") || !input.hostname.split(".").every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))) {
      throw new Error(`Invalid hostname: ${input.hostname}`);
    }
    if(!["local","caddy-auto","caddy-internal","cloudflare"].includes(input.tlsMode)||!["worker","pages"].includes(input.targetType)||!/^\/(?!\/)[^?#\s]*$/.test(input.pattern)||input.pattern.includes("*")&&!input.pattern.endsWith("/*")||input.pattern.slice(0,-1).includes("*"))throw Error("Invalid route pattern or TLS mode");
    if(this.list().some(r=>r.hostname.toLowerCase()===input.hostname.toLowerCase()&&r.tlsMode!==input.tlsMode))throw Error("Conflicting TLS mode for hostname");
    if(this.list().some(r=>r.hostname.toLowerCase()===input.hostname.toLowerCase()&&r.pattern===input.pattern))throw Error("Duplicate custom route");
    const rec: RouteRecord = {
      ...input,
      id: crypto.randomUUID(),
      createdAt: new Date().toISOString(),
    };
    this.routes.set(rec.id, rec);
    this.save();
    return rec;
  }

  list(): RouteRecord[] {
    return Array.from(this.routes.values());
  }

  delete(id: string): boolean {
    const ok = this.routes.delete(id);
    if (ok) this.save();
    return ok;
  }

  resolve(hostname: string, reqPath: string): RouteRecord | null {
    const cleanHost = hostname.split(":")[0].toLowerCase();
    for (const r of this.list().sort((a,b)=>b.pattern.length-a.pattern.length)) {
      if (r.hostname.toLowerCase() !== cleanHost) continue;
      if (r.pattern === "/*" || reqPath === r.pattern || (r.pattern.endsWith("/*") && reqPath.startsWith(r.pattern.slice(0, -1)))) {
        return r;
      }
    }
    return null;
  }
}

/** Export only configuration; certificate issuance/reload remains an operator action. */
export function renderCaddyRoutes(routes:RouteRecord[]):string {
 const hosts=new Map<string,RouteRecord["tlsMode"]>();
 for(const r of routes){
   const host=r.hostname.toLowerCase();
   if(host.length>253||!host.includes(".")||!host.split(".").every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)))throw Error("Invalid saved hostname");
   if(!["local","caddy-auto","caddy-internal","cloudflare"].includes(r.tlsMode))throw Error("Invalid saved TLS mode");
   if(hosts.has(host)&&hosts.get(host)!==r.tlsMode)throw Error("Conflicting saved TLS mode");
   hosts.set(host,r.tlsMode);
 }
 return "# Generated V8Box custom routes. Review before installing.\n"+[...hosts].map(([host,mode])=>{
   const address=mode==="local"||mode==="cloudflare"?"http://"+host:host;
   return [address+" {", ...(mode==="caddy-internal"?["  tls internal"]:[]),"  reverse_proxy v8box:8000 {","    header_up Host {host}","    header_up X-Forwarded-For {remote_host}","    header_up X-Forwarded-Proto {scheme}","  }","}"].join("\n");
 }).join("\n\n")+"\n";
}
