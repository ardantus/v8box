import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

// ============================================================================
// 1. DURABLE WORKFLOWS
// ============================================================================

export interface WorkflowRunRecord {
  id: string;
  name: string;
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
  ): Promise<WorkflowRunRecord> {
    const now = new Date().toISOString();
    const record: WorkflowRunRecord = {
      id: crypto.randomUUID(),
      name,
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
}

// ============================================================================
// 2. CONTAINERS REGISTRY
// ============================================================================

export interface ContainerWorkload {
  id: string;
  name: string;
  image: string;
  port: number;
  status: "registered" | "running" | "stopped";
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
          if (c?.id) this.items.set(c.id, c);
        }
      } catch { /* ignore */ }
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.items.values()), null, 2), "utf8");
  }

  register(name: string, image: string, port = 8080): ContainerWorkload {
    const rec: ContainerWorkload = {
      id: crypto.randomUUID(),
      name: name.trim(),
      image: image.trim(),
      port,
      status: "registered",
      createdAt: new Date().toISOString(),
    };
    this.items.set(rec.id, rec);
    this.save();
    return rec;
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
}

// ============================================================================
// 4. AI GATEWAY, WORKERS AI & BROWSER AUTOMATION REGISTRIES
// ============================================================================

export interface AiProviderConfig {
  id: string;
  name: string;
  provider: "ollama" | "openai-compatible" | "llama.cpp";
  endpoint: string;
  defaultModel: string;
  enabled: boolean;
}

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

  constructor(filePath = "./storage/ai-gateway.json") {
    this.filePath = filePath;
    if (fs.existsSync(this.filePath)) {
      try {
        this.providers = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as AiProviderConfig[];
      } catch { /* ignore */ }
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.providers, null, 2), "utf8");
  }

  addProvider(input: Omit<AiProviderConfig, "id">): AiProviderConfig {
    const rec: AiProviderConfig = { id: crypto.randomUUID(), ...input };
    this.providers.push(rec);
    this.save();
    return rec;
  }

  list(): AiProviderConfig[] {
    return [...this.providers];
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
}
