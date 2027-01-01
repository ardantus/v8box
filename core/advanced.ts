import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// ============================================================================
// 1. DURABLE WORKFLOWS
// ============================================================================

export interface WorkflowRunRecord {
  id: string;
  name: string;
  action?: string;
  target?: string;
  status: "queued" | "running" | "completed" | "failed";
  steps: Array<{ name: string; status: "pending" | "done" | "failed"; output?: unknown; error?: string }>;
  createdAt: string;
  updatedAt: string;
}

export class WorkflowEngine {
  private runs = new Map<string, WorkflowRunRecord>();
  private filePath: string;

  constructor(filePath = "./storage/workflows.json") {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as WorkflowRunRecord[];
      for (const r of raw) if (r?.id) this.runs.set(r.id, r);
    } catch { /* ignore */ }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.runs.values()), null, 2), "utf8");
  }

  async execute(
    name: string,
    steps: Array<{ name: string; run: (prev: unknown) => Promise<unknown> | unknown }>,
    meta?: { action?: string; target?: string },
  ): Promise<WorkflowRunRecord> {
    const now = new Date().toISOString();
    const record: WorkflowRunRecord = {
      id: crypto.randomUUID(),
      name,
      action: meta?.action,
      target: meta?.target,
      status: "running",
      steps: steps.map((s) => ({ name: s.name, status: "pending" })),
      createdAt: now,
      updatedAt: now,
    };
    this.runs.set(record.id, record);
    this.save();

    let prev: unknown = undefined;
    for (let i = 0; i < steps.length; i++) {
      try {
        prev = await steps[i].run(prev);
        record.steps[i] = { name: steps[i].name, status: "done", output: prev };
        record.updatedAt = new Date().toISOString();
        this.save();
      } catch (err) {
        record.steps[i] = { name: steps[i].name, status: "failed", error: String(err) };
        record.status = "failed";
        record.updatedAt = new Date().toISOString();
        this.save();
        return record;
      }
    }

    record.status = "completed";
    record.updatedAt = new Date().toISOString();
    this.save();
    return record;
  }

  list(): WorkflowRunRecord[] {
    return Array.from(this.runs.values()).reverse();
  }

  update(id: string, name: string): WorkflowRunRecord | null {
    const existing = this.runs.get(id);
    if (!existing) return null;
    const trimmed = name.trim();
    if (!trimmed) return null;
    existing.name = trimmed;
    existing.updatedAt = new Date().toISOString();
    this.runs.set(id, existing);
    this.save();
    return existing;
  }

  delete(id: string): boolean {
    const deleted = this.runs.delete(id);
    if (deleted) this.save();
    return deleted;
  }
}

// ============================================================================
// 2. CONTAINERS REGISTRY
// ============================================================================

export interface ContainerWorkload {
  id: string;
  name: string;
  sourceType: "image" | "git";
  image: string;
  gitUrl?: string;
  branch?: string;
  buildCommand?: string;
  startCommand?: string;
  envVars?: string;
  port: number;
  status: "registered" | "building" | "running" | "stopped" | "failed";
  lastDeployAt?: string;
  lastLog?: string;
  createdAt: string;
}

export class ContainerRegistry {
  private items = new Map<string, ContainerWorkload>();
  private filePath: string;

  constructor(filePath = "./storage/containers.json") {
    this.filePath = filePath;
    if (fs.existsSync(this.filePath)) {
      try {
        for (const c of JSON.parse(fs.readFileSync(this.filePath, "utf8")) as ContainerWorkload[]) {
          if (c?.id) this.items.set(c.id, { sourceType: "image", ...c });
        }
      } catch { /* ignore */ }
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.items.values()), null, 2), "utf8");
  }

  register(
    name: string,
    image: string,
    port = 8080,
    extra?: {
      sourceType?: "image" | "git";
      gitUrl?: string;
      branch?: string;
      buildCommand?: string;
      startCommand?: string;
      envVars?: string;
    },
  ): ContainerWorkload {
    const sourceType = extra?.sourceType || (extra?.gitUrl ? "git" : "image");
    const rec: ContainerWorkload = {
      id: crypto.randomUUID(),
      name: name.trim(),
      sourceType,
      image: (image || (sourceType === "git" ? "git-build" : "nginx:alpine")).trim(),
      gitUrl: extra?.gitUrl?.trim() || undefined,
      branch: (extra?.branch || "main").trim(),
      buildCommand: extra?.buildCommand?.trim() || undefined,
      startCommand: extra?.startCommand?.trim() || undefined,
      envVars: extra?.envVars?.trim() || undefined,
      port,
      status: "registered",
      createdAt: new Date().toISOString(),
    };
    this.items.set(rec.id, rec);
    this.save();
    return rec;
  }

  get(id: string): ContainerWorkload | null {
    return this.items.get(id) || null;
  }

  update(
    id: string,
    patch: Partial<Pick<ContainerWorkload, "name" | "image" | "gitUrl" | "branch" | "buildCommand" | "startCommand" | "envVars" | "port" | "status" | "lastDeployAt" | "lastLog">>,
  ): ContainerWorkload {
    const rec = this.items.get(id);
    if (!rec) throw new Error("Container not found");
    if (patch.name !== undefined) rec.name = patch.name.trim();
    if (patch.image !== undefined) rec.image = patch.image.trim();
    if (patch.gitUrl !== undefined) rec.gitUrl = patch.gitUrl.trim() || undefined;
    if (patch.branch !== undefined) rec.branch = patch.branch.trim() || "main";
    if (patch.buildCommand !== undefined) rec.buildCommand = patch.buildCommand.trim() || undefined;
    if (patch.startCommand !== undefined) rec.startCommand = patch.startCommand.trim() || undefined;
    if (patch.envVars !== undefined) rec.envVars = patch.envVars.trim() || undefined;
    if (patch.port !== undefined) rec.port = Number(patch.port);
    if (patch.status !== undefined) rec.status = patch.status;
    if (patch.lastDeployAt !== undefined) rec.lastDeployAt = patch.lastDeployAt;
    if (patch.lastLog !== undefined) rec.lastLog = patch.lastLog;
    this.save();
    return rec;
  }

  delete(id: string): boolean {
    const ok = this.items.delete(id);
    if (ok) this.save();
    return ok;
  }

  list(): ContainerWorkload[] {
    return Array.from(this.items.values());
  }
}

// ============================================================================
// 3. LOCAL VECTOR DATABASE (Cosine Similarity)
// ============================================================================

export interface VectorRecord {
  id: string;
  namespace: string;
  values: number[];
  metadata?: Record<string, unknown>;
}

function cosineSimilarity(a: number[], b: number[]): number {
  const len = Math.min(a.length, b.length);
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < len; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  return denom === 0 ? 0 : dot / denom;
}

export class VectorStore {
  private vectors: VectorRecord[] = [];
  private filePath: string;

  constructor(filePath = "./storage/vectors.json") {
    this.filePath = filePath;
    if (fs.existsSync(this.filePath)) {
      try {
        this.vectors = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as VectorRecord[];
      } catch { /* ignore */ }
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.vectors, null, 2), "utf8");
  }

  upsert(namespace: string, id: string, values: number[], metadata?: Record<string, unknown>): void {
    this.vectors = this.vectors.filter((v) => !(v.namespace === namespace && v.id === id));
    this.vectors.push({ id, namespace, values, metadata });
    this.save();
  }

  query(namespace: string, vector: number[], topK = 5): Array<{ id: string; score: number; metadata?: Record<string, unknown> }> {
    return this.vectors
      .filter((v) => v.namespace === namespace)
      .map((v) => ({ id: v.id, score: cosineSimilarity(vector, v.values), metadata: v.metadata }))
      .sort((a, b) => b.score - a.score)
      .slice(0, topK);
  }

  listNamespaces(): Array<{ namespace: string; count: number }> {
    const counts = new Map<string, number>();
    for (const v of this.vectors) counts.set(v.namespace, (counts.get(v.namespace) || 0) + 1);
    return Array.from(counts.entries()).map(([namespace, count]) => ({ namespace, count }));
  }

  deleteNamespace(namespace: string): boolean {
    const before = this.vectors.length;
    this.vectors = this.vectors.filter((v) => v.namespace !== namespace);
    if (this.vectors.length !== before) {
      this.save();
      return true;
    }
    return false;
  }
}

// ============================================================================
// 4. AI GATEWAY, WORKERS AI & BROWSER AUTOMATION REGISTRIES
// ============================================================================

export type AiProviderKind =
  | "cloudflare"
  | "openrouter"
  | "yetaai"
  | "gemini"
  | "anthropic"
  | "openai"
  | "ollama"
  | "llama.cpp"
  | "openai-compatible";

export interface AiProviderConfig {
  id: string;
  name: string;
  provider: AiProviderKind;
  endpoint: string;
  defaultModel: string;
  accountId?: string;
  encryptedApiKey?: { iv: string; tag: string; ciphertext: string };
  hasApiKey: boolean;
  enabled: boolean;
}

export type SafeAiProviderConfig = Omit<AiProviderConfig, "encryptedApiKey">;

export const AI_PROVIDER_DEFAULTS: Record<AiProviderKind, { endpoint: string; model: string }> = {
  cloudflare: { endpoint: "https://api.cloudflare.com/client/v4/accounts/{accountId}/ai/v1", model: "@cf/meta/llama-3.1-8b-instruct" },
  openrouter: { endpoint: "https://openrouter.ai/api/v1", model: "openai/gpt-4o-mini" },
  yetaai: { endpoint: "https://api.yeta.ai/v1", model: "gpt-4o-mini" },
  gemini: { endpoint: "https://generativelanguage.googleapis.com/v1beta/openai", model: "gemini-2.0-flash" },
  anthropic: { endpoint: "https://api.anthropic.com/v1", model: "claude-3-5-sonnet-latest" },
  openai: { endpoint: "https://api.openai.com/v1", model: "gpt-4o-mini" },
  ollama: { endpoint: "http://localhost:11434/v1", model: "llama3.2" },
  "llama.cpp": { endpoint: "http://localhost:8081/v1", model: "local-model" },
  "openai-compatible": { endpoint: "http://localhost:8001/v1", model: "default" },
};

export interface BrowserJobRecord {
  id: string;
  url: string;
  action: "screenshot" | "pdf" | "scrape";
  status: "queued" | "completed" | "failed";
  createdAt: string;
}

export class AiGatewayRegistry {
  private providers: AiProviderConfig[] = [];
  private filePath: string;
  private keyBuf: Buffer;

  constructor(filePath = "./storage/ai-gateway.json", masterKey = "v8box-dev-master-key") {
    this.filePath = filePath;
    this.keyBuf = crypto.createHash("sha256").update(masterKey).digest();
    if (fs.existsSync(this.filePath)) {
      try {
        this.providers = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as AiProviderConfig[];
      } catch { /* ignore */ }
    }
  }

  private encryptKey(plaintext: string): { iv: string; tag: string; ciphertext: string } {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv("aes-256-gcm", this.keyBuf, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    return { iv: iv.toString("hex"), tag: cipher.getAuthTag().toString("hex"), ciphertext: encrypted.toString("hex") };
  }

  private decryptKey(enc?: { iv: string; tag: string; ciphertext: string }): string | null {
    if (!enc) return null;
    const decipher = crypto.createDecipheriv("aes-256-gcm", this.keyBuf, Buffer.from(enc.iv, "hex"));
    decipher.setAuthTag(Buffer.from(enc.tag, "hex"));
    return Buffer.concat([decipher.update(Buffer.from(enc.ciphertext, "hex")), decipher.final()]).toString("utf8");
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.providers, null, 2), "utf8");
  }

  addProvider(input: {
    name: string;
    provider: AiProviderKind;
    endpoint?: string;
    defaultModel?: string;
    accountId?: string;
    apiKey?: string;
    enabled?: boolean;
  }): SafeAiProviderConfig {
    const defaults = AI_PROVIDER_DEFAULTS[input.provider] || AI_PROVIDER_DEFAULTS["openai-compatible"];
    let endpoint = (input.endpoint || defaults.endpoint).trim();
    if (input.provider === "cloudflare" && input.accountId && endpoint.includes("{accountId}")) {
      endpoint = endpoint.replace("{accountId}", input.accountId.trim());
    }
    const rawKey = (input.apiKey || "").trim();
    const rec: AiProviderConfig = {
      id: crypto.randomUUID(),
      name: input.name.trim(),
      provider: input.provider,
      endpoint,
      defaultModel: (input.defaultModel || defaults.model).trim(),
      accountId: input.accountId?.trim() || undefined,
      encryptedApiKey: rawKey ? this.encryptKey(rawKey) : undefined,
      hasApiKey: Boolean(rawKey),
      enabled: input.enabled ?? true,
    };
    this.providers.push(rec);
    this.save();
    const { encryptedApiKey: _hidden, ...safe } = rec;
    return safe;
  }

  updateProvider(
    id: string,
    patch: { name?: string; endpoint?: string; defaultModel?: string; accountId?: string; apiKey?: string; enabled?: boolean },
  ): SafeAiProviderConfig {
    const rec = this.providers.find((p) => p.id === id);
    if (!rec) throw new Error("AI provider not found");
    if (patch.name !== undefined) rec.name = patch.name.trim();
    if (patch.endpoint !== undefined) rec.endpoint = patch.endpoint.trim();
    if (patch.defaultModel !== undefined) rec.defaultModel = patch.defaultModel.trim();
    if (patch.accountId !== undefined) rec.accountId = patch.accountId.trim() || undefined;
    if (patch.enabled !== undefined) rec.enabled = Boolean(patch.enabled);
    if (patch.apiKey && patch.apiKey.trim()) {
      rec.encryptedApiKey = this.encryptKey(patch.apiKey.trim());
      rec.hasApiKey = true;
    }
    this.save();
    const { encryptedApiKey: _hidden, ...safe } = rec;
    return safe;
  }

  deleteProvider(id: string): boolean {
    const before = this.providers.length;
    this.providers = this.providers.filter((p) => p.id !== id);
    if (this.providers.length !== before) {
      this.save();
      return true;
    }
    return false;
  }

  list(): SafeAiProviderConfig[] {
    return this.providers.map(({ encryptedApiKey: _hidden, ...safe }) => safe);
  }

  buildUpstreamRequest(
    providerId: string,
    prompt: string,
    modelOverride?: string,
  ): { url: string; headers: Record<string, string>; body: Record<string, unknown> } {
    const rec = this.providers.find((p) => p.id === providerId);
    if (!rec) throw new Error("AI provider not found");
    const apiKey = this.decryptKey(rec.encryptedApiKey);
    const model = (modelOverride || rec.defaultModel).trim();
    const base = rec.endpoint.replace(/\/$/, "");

    if (rec.provider === "anthropic") {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        "anthropic-version": "2023-06-01",
      };
      if (apiKey) headers["x-api-key"] = apiKey;
      return {
        url: `${base}/messages`,
        headers,
        body: { model, max_tokens: 512, messages: [{ role: "user", content: prompt }] },
      };
    }

    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (apiKey) headers["Authorization"] = `Bearer ${apiKey}`;
    if (rec.provider === "openrouter") {
      headers["HTTP-Referer"] = "https://v8box.local";
      headers["X-Title"] = "V8Box AI Gateway";
    }
    return {
      url: `${base}/chat/completions`,
      headers,
      body: { model, messages: [{ role: "user", content: prompt }] },
    };
  }
}

export class BrowserJobRegistry {
  private jobs: BrowserJobRecord[] = [];
  private filePath: string;

  constructor(filePath = "./storage/browser-jobs.json") {
    this.filePath = filePath;
    if (fs.existsSync(this.filePath)) {
      try {
        this.jobs = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as BrowserJobRecord[];
      } catch { /* ignore */ }
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.jobs, null, 2), "utf8");
  }

  enqueue(url: string, action: BrowserJobRecord["action"]): BrowserJobRecord {
    const rec: BrowserJobRecord = {
      id: crypto.randomUUID(),
      url,
      action,
      status: "queued",
      createdAt: new Date().toISOString(),
    };
    this.jobs.push(rec);
    this.save();
    return rec;
  }

  list(): BrowserJobRecord[] {
    return this.jobs.slice().reverse();
  }

  delete(id: string): boolean {
    const before = this.jobs.length;
    this.jobs = this.jobs.filter((j) => j.id !== id);
    if (this.jobs.length !== before) {
      this.save();
      return true;
    }
    return false;
  }

  async run(id: string): Promise<BrowserJobRecord | null> {
    const job = this.jobs.find((j) => j.id === id);
    if (!job) return null;
    try {
      const parsed = new URL(job.url);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
        throw new Error("Only http/https URLs are supported");
      }
      const res = await fetch(job.url, { signal: AbortSignal.timeout(10000) });
      const html = await res.text();
      const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
      const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "";
      const textSnippet = html
        .replace(/<script[\s\S]*?<\/script>/gi, " ")
        .replace(/<style[\s\S]*?<\/style>/gi, " ")
        .replace(/<[^>]+>/g, " ")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 400);
      job.status = "completed";
      job.result = JSON.stringify({
        action: job.action,
        httpStatus: res.status,
        title,
        bytes: html.length,
        snippet: textSnippet,
        ranAt: new Date().toISOString(),
      }, null, 2);
    } catch (err) {
      job.status = "failed";
      job.result = JSON.stringify({ error: String(err), ranAt: new Date().toISOString() }, null, 2);
    }
    this.save();
    return job;
  }
}
