import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { safeFetch, type EgressPolicy } from "./egress.ts";
import { redactSecrets } from "./security.ts";

export type AiProviderKind =
  | "openai"
  | "openrouter"
  | "anthropic"
  | "gemini"
  | "cloudflare-workers-ai"
  | "ollama"
  | "llama.cpp"
  | "tokenharbor"
  | "custom-openai";

export type AiCapability = "chat" | "embeddings" | "tools" | "vision" | "stream";

export interface AiProviderRecord {
  id: string;
  name: string;
  kind: AiProviderKind;
  baseUrl: string;
  accountId?: string;
  enabled: boolean;
  allowPrivateEndpoint?: boolean;
  apiKeyEnc?: string;
  createdAt: string;
}

export interface AiModelAlias {
  alias: string;
  providerId: string;
  upstreamModel: string;
  capabilities: AiCapability[];
  fallbackAlias?: string;
  allowedProjects?: string[];
  inputCostPer1M?: number;
  outputCostPer1M?: number;
}

export interface AiUsageEvent {
  id: string;
  timestamp: string;
  projectId: string;
  alias: string;
  providerId: string;
  upstreamModel: string;
  status: number;
  latencyMs: number;
  promptTokens?: number;
  completionTokens?: number;
  usageSource: "provider" | "unknown";
  estimatedCostUsd: number | "unknown";
  fallbackUsed: boolean;
  error?: string;
}

function deriveKey(masterKey: string): Buffer {
  return crypto.createHash("sha256").update(masterKey).digest();
}

function encryptKey(plaintext: string, masterKey: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", deriveKey(masterKey), iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString("hex")}:${tag.toString("hex")}:${enc.toString("hex")}`;
}

function decryptKey(encoded: string, masterKey: string): string {
  const [ivHex, tagHex, dataHex] = encoded.split(":");
  const decipher = crypto.createDecipheriv("aes-256-gcm", deriveKey(masterKey), Buffer.from(ivHex, "hex"));
  decipher.setAuthTag(Buffer.from(tagHex, "hex"));
  return Buffer.concat([decipher.update(Buffer.from(dataHex, "hex")), decipher.final()]).toString("utf8");
}

/**
 * M05: Workers AI + AI Gateway — Encrypted provider credentials, model aliases,
 * project scoping, egress policy enforcement, retries/fallbacks, and usage telemetry.
 */
export class AiGatewayService {
  private providers: AiProviderRecord[] = [];
  private models: AiModelAlias[] = [];
  private usage: AiUsageEvent[] = [];
  private filePath: string;
  private masterKey: string;

  constructor(filePath = "./storage/ai-gateway.json", masterKey = "v8box-default-dev-key") {
    this.filePath = filePath;
    this.masterKey = masterKey;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const d = JSON.parse(fs.readFileSync(this.filePath, "utf8"));
      this.providers = Array.isArray(d.providers) ? d.providers : [];
      this.models = Array.isArray(d.models) ? d.models : [];
      this.usage = Array.isArray(d.usage) ? d.usage : [];
    } catch {
      this.providers = [];
      this.models = [];
      this.usage = [];
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(
      this.filePath + ".tmp",
      JSON.stringify({ providers: this.providers, models: this.models, usage: this.usage.slice(-1000) }, null, 2),
      "utf8",
    );
    fs.renameSync(this.filePath + ".tmp", this.filePath);
  }

  upsertProvider(input: {
    id?: string;
    name: string;
    kind: AiProviderKind;
    baseUrl: string;
    accountId?: string;
    enabled?: boolean;
    allowPrivateEndpoint?: boolean;
    apiKey?: string;
  }): Omit<AiProviderRecord, "apiKeyEnc"> & { hasApiKey: boolean } {
    if (input.kind === "cloudflare-workers-ai" && !input.accountId) {
      throw new Error("Cloudflare Workers AI requires accountId");
    }
    const existing = input.id ? this.providers.find((p) => p.id === input.id) : undefined;
    const rec: AiProviderRecord = {
      id: existing?.id || input.id || crypto.randomUUID(),
      name: input.name,
      kind: input.kind,
      baseUrl: input.baseUrl.replace(/\/+$/, ""),
      accountId: input.accountId,
      enabled: input.enabled ?? true,
      allowPrivateEndpoint: input.allowPrivateEndpoint ?? false,
      apiKeyEnc: input.apiKey ? encryptKey(input.apiKey, this.masterKey) : existing?.apiKeyEnc,
      createdAt: existing?.createdAt || new Date().toISOString(),
    };
    if (existing) Object.assign(existing, rec);
    else this.providers.push(rec);
    this.save();
    const { apiKeyEnc, ...safe } = rec;
    return { ...safe, hasApiKey: Boolean(apiKeyEnc) };
  }

  listProviders(): Array<Omit<AiProviderRecord, "apiKeyEnc"> & { hasApiKey: boolean }> {
    return this.providers.map(({ apiKeyEnc, ...safe }) => ({ ...safe, hasApiKey: Boolean(apiKeyEnc) }));
  }

  upsertModel(model: AiModelAlias): AiModelAlias {
    const idx = this.models.findIndex((m) => m.alias === model.alias);
    if (idx >= 0) this.models[idx] = model;
    else this.models.push(model);
    this.save();
    return model;
  }

  listModels(): AiModelAlias[] {
    return this.models.slice();
  }

  listUsage(projectId?: string, limit = 100): AiUsageEvent[] {
    return this.usage.filter((u) => !projectId || u.projectId === projectId).slice(-limit).reverse();
  }

  private buildEgressPolicy(provider: AiProviderRecord, timeoutMs = 15_000): EgressPolicy {
    const u = new URL(provider.baseUrl);
    const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
    return {
      allowPrivate: Boolean(provider.allowPrivateEndpoint),
      allowedHosts: [u.hostname],
      allowedPorts: [port],
      timeoutMs,
    };
  }

  async run(
    projectId: string,
    alias: string,
    input: { messages?: Array<{ role: string; content: string }>; prompt?: string; input?: string | string[]; stream?: boolean },
    options?: { capability?: "chat" | "embeddings"; timeoutMs?: number; allowFallback?: boolean },
  ): Promise<{ ok: boolean; status: number; data?: unknown; error?: string; providerId?: string; fallbackUsed?: boolean }> {
    const cap = options?.capability || (input.input !== undefined ? "embeddings" : "chat");
    const model = this.models.find((m) => m.alias === alias);
    if (!model) return { ok: false, status: 404, error: `Unknown AI model alias: ${alias}` };
    if (model.allowedProjects && model.allowedProjects.length > 0 && !model.allowedProjects.includes(projectId)) {
      return { ok: false, status: 403, error: `Project ${projectId} is not allowed to use model ${alias}` };
    }
    if (!model.capabilities.includes(cap)) {
      return { ok: false, status: 400, error: `Model ${alias} does not support capability: ${cap}` };
    }

    const attempt = async (m: AiModelAlias, fallbackUsed: boolean) => {
      const provider = this.providers.find((p) => p.id === m.providerId);
      if (!provider) return { ok: false, status: 404, error: "AI provider not found", providerId: m.providerId, fallbackUsed };
      if (!provider.enabled) return { ok: false, status: 503, error: `AI provider ${provider.name} is disabled`, providerId: provider.id, fallbackUsed };

      const start = Date.now();
      const endpoint = cap === "embeddings"
        ? `${provider.baseUrl}/v1/embeddings`
        : `${provider.baseUrl}/v1/chat/completions`;
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (provider.apiKeyEnc) {
        headers["Authorization"] = `Bearer ${decryptKey(provider.apiKeyEnc, this.masterKey)}`;
      }
      const body = cap === "embeddings"
        ? { model: m.upstreamModel, input: input.input ?? input.prompt ?? "" }
        : {
            model: m.upstreamModel,
            messages: input.messages || [{ role: "user", content: input.prompt || "" }],
            stream: Boolean(input.stream),
          };

      try {
        const resp = await safeFetch(
          endpoint,
          { method: "POST", headers, body: JSON.stringify(body) },
          this.buildEgressPolicy(provider, options?.timeoutMs ?? 15_000),
        );
        const latencyMs = Date.now() - start;
        const text = await resp.text();
        let parsed: Record<string, unknown> | undefined;
        try { parsed = JSON.parse(text); } catch { /* non-json */ }

        const usage = parsed?.usage as { prompt_tokens?: number; completion_tokens?: number } | undefined;
        const promptTokens = typeof usage?.prompt_tokens === "number" ? usage.prompt_tokens : undefined;
        const completionTokens = typeof usage?.completion_tokens === "number" ? usage.completion_tokens : undefined;
        const hasRates = m.inputCostPer1M !== undefined && m.outputCostPer1M !== undefined;
        const estimatedCostUsd: number | "unknown" =
          hasRates && promptTokens !== undefined && completionTokens !== undefined
            ? Math.round(((promptTokens * m.inputCostPer1M! + completionTokens * m.outputCostPer1M!) / 1_000_000) * 1e6) / 1e6
            : "unknown";

        this.usage.push({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          projectId,
          alias: m.alias,
          providerId: provider.id,
          upstreamModel: m.upstreamModel,
          status: resp.status,
          latencyMs,
          promptTokens,
          completionTokens,
          usageSource: promptTokens !== undefined ? "provider" : "unknown",
          estimatedCostUsd,
          fallbackUsed,
          error: resp.ok ? undefined : redactSecrets(text.slice(0, 300)),
        });
        this.save();

        if (!resp.ok) {
          return { ok: false, status: resp.status, error: redactSecrets(text.slice(0, 300)), providerId: provider.id, fallbackUsed };
        }
        return { ok: true, status: resp.status, data: parsed ?? text, providerId: provider.id, fallbackUsed };
      } catch (err) {
        const latencyMs = Date.now() - start;
        const msg = redactSecrets(err instanceof Error ? err.message : String(err));
        this.usage.push({
          id: crypto.randomUUID(),
          timestamp: new Date().toISOString(),
          projectId,
          alias: m.alias,
          providerId: provider.id,
          upstreamModel: m.upstreamModel,
          status: 502,
          latencyMs,
          usageSource: "unknown",
          estimatedCostUsd: "unknown",
          fallbackUsed,
          error: msg,
        });
        this.save();
        return { ok: false, status: 502, error: msg, providerId: provider.id, fallbackUsed };
      }
    };

    const primary = await attempt(model, false);
    if (primary.ok) return primary;
    if ((options?.allowFallback ?? true) && model.fallbackAlias) {
      const fbModel = this.models.find((m) => m.alias === model.fallbackAlias);
      if (fbModel) return attempt(fbModel, true);
    }
    return primary;
  }
}
