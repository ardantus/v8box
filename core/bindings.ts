import fs from "node:fs";
import path from "node:path";

export type BindingType =
  | "DB"
  | "R2_BUCKET"
  | "KV_NAMESPACE"
  | "QUEUE"
  | "DURABLE_OBJECT"
  | "ASSETS"
  | "SERVICE"
  | "AI"
  | "ANALYTICS"
  | "VECTORIZE"
  | "CACHE"
  | "ENV"
  | "SECRETS";

export interface BindingDefinition {
  name: string;
  type: BindingType;
  className?: string; // named export for durable object actor
  target: string; // resource ID, database name, bucket name, or env value
}

export interface WorkerBindingsRecord {
  workerName: string;
  projectId: string;
  compatibilityDate: string;
  routes: string[];
  enabled: boolean;
  runtime?: "legacy-deno" | "workerd";
  allowEgress?: boolean;
  allowWebSocket?: boolean;
  bindings: BindingDefinition[];
  queueConsumers?: string[];
  cronMode?: "http" | "scheduled";
  previewBindings?: BindingDefinition[];
}

export class BindingRegistry {
  private records = new Map<string, WorkerBindingsRecord>();
  private filePath: string;

  constructor(filePath = "./storage/bindings.json") {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as WorkerBindingsRecord[];
      for (const r of raw) {
        if (r && r.workerName) this.records.set(r.workerName, r);
      }
    } catch {
      // Ignore corrupt file
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.records.values()), null, 2), "utf8");
  }

  setWorkerBindings(record: WorkerBindingsRecord): WorkerBindingsRecord {
    if (!/^[a-zA-Z0-9_-]{1,64}(?:\.ts)?$/.test(record.workerName)) throw new Error("Invalid worker name");
    if (!/^\d{4}-\d{2}-\d{2}$/.test(record.compatibilityDate)) throw new Error("Invalid compatibility date");
    const names = new Set<string>();
    for (const b of record.bindings) {
      if (!/^[A-Z_][A-Z0-9_]*$/i.test(b.name)) {
        throw new Error(`Invalid binding name: ${b.name}`);
      }
      if (names.has(b.name)) {
        throw new Error(`Duplicate binding name: ${b.name}`);
      }
      names.add(b.name);
    }
    this.records.set(record.workerName, record);
    this.save();
    return record;
  }

  list(): WorkerBindingsRecord[] { return [...this.records.values()]; }

  getWorkerBindings(workerName: string): WorkerBindingsRecord | null {
    return this.records.get(workerName) || null;
  }

  canAccessResource(workerName: string, type: BindingType, target: string): boolean {
    const rec = this.records.get(workerName);
    if (!rec || !rec.enabled) return false;
    return rec.bindings.some((b) => b.type === type && b.target === target);
  }
}

export interface WranglerParseResult {
  name?: string;
  main?: string;
  compatibilityDate?: string;
  bindings: BindingDefinition[];
  diagnostics: string[];
}

/**
 * Parses a documented subset of wrangler.jsonc / wrangler.toml
 * and returns explicit diagnostics for unsupported fields.
 */
export function parseWranglerConfig(raw: string, format: "jsonc" | "toml"): WranglerParseResult {
  const diagnostics: string[] = [];
  const bindings: BindingDefinition[] = [];

  if (format === "jsonc") {
    const stripped = raw
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");
    const obj = JSON.parse(stripped) as Record<string, unknown>;

    const supportedKeys = new Set([
      "name",
      "main",
      "compatibility_date",
      "d1_databases",
      "r2_buckets",
      "kv_namespaces",
      "queues",
      "durable_objects",
      "vars",
    ]);

    for (const key of Object.keys(obj)) {
      if (!supportedKeys.has(key)) {
        diagnostics.push(`Unsupported wrangler.jsonc field: '${key}'`);
      }
    }

    for (const d1 of (obj.d1_databases as Array<Record<string, string>> | undefined) || []) {
      if (d1.binding && (d1.database_name || d1.database_id)) {
        bindings.push({ name: d1.binding, type: "DB", target: d1.database_name || d1.database_id });
      }
    }
    for (const r2 of (obj.r2_buckets as Array<Record<string, string>> | undefined) || []) {
      if (r2.binding && r2.bucket_name) {
        bindings.push({ name: r2.binding, type: "R2_BUCKET", target: r2.bucket_name });
      }
    }
    for (const kv of (obj.kv_namespaces as Array<Record<string, string>> | undefined) || []) {
      if (kv.binding && kv.id) {
        bindings.push({ name: kv.binding, type: "KV_NAMESPACE", target: kv.id });
      }
    }
    for (const q of ((obj.queues as any)?.producers || [])) {
      if (q.binding && q.queue) bindings.push({name:q.binding,type:"QUEUE",target:q.queue});
    }
    for (const d of ((obj.durable_objects as any)?.bindings || [])) {
      if(d.name&&d.class_name&&!d.script_name)bindings.push({name:d.name,type:"DURABLE_OBJECT",target:d.name,className:d.class_name});
      else diagnostics.push("Cross-script durable objects not supported");
    }
    for (const [k, v] of Object.entries((obj.vars as Record<string, string> | undefined) || {})) {
      bindings.push({ name: k, type: "ENV", target: String(v) });
    }

    return {
      name: obj.name ? String(obj.name) : undefined,
      main: obj.main ? String(obj.main) : undefined,
      compatibilityDate: obj.compatibility_date ? String(obj.compatibility_date) : undefined,
      bindings,
      diagnostics,
    };
  }

  // Minimal TOML top-level key parser for name, main, compatibility_date
  const result: WranglerParseResult = { bindings, diagnostics };
  for (const line of raw.split("\n")) {
    const clean = line.replace(/#.*$/, "").trim();
    if (!clean || clean.startsWith("[")) continue;
    const match = clean.match(/^([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"$/);
    if (!match) continue;
    const [, key, val] = match;
    if (key === "name") result.name = val;
    else if (key === "main") result.main = val;
    else if (key === "compatibility_date") result.compatibilityDate = val;
    else diagnostics.push(`Unsupported wrangler.toml top-level key: '${key}'`);
  }
  return result;
}
