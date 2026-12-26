import fs from "node:fs";
import path from "node:path";
import process from "node:process";

export type RuntimeKind = "workerd" | "legacy-deno";

export interface WorkerRuntimeConfig {
  workerId: string;
  name: string;
  entrypointPath: string;
  compatibilityDate: string;
  compatibilityFlags?: string[];
  timeoutMs?: number;
  maxMemoryMb?: number;
  allowEgress?: boolean;
  bindings?: Record<string, { type: string; value?: string; target?: string }>;
}

export interface RuntimeHealth {
  runtime: RuntimeKind;
  status: "ready" | "stopped" | "unavailable";
  pid?: number;
  binaryPath?: string;
  detail?: string;
}

export interface WorkerRuntimeAdapter {
  readonly kind: RuntimeKind;
  health(): Promise<RuntimeHealth>;
  validateConfig(cfg: WorkerRuntimeConfig): { ok: true } | { ok: false; error: string };
  generateConfig(cfg: WorkerRuntimeConfig): string;
}

const COMPAT_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Generates a valid Workerd Cap'n Proto configuration for an ES module Worker
 * (`export default { async fetch(request, env, ctx) { ... } }`).
 */
export function generateWorkerdCapnp(cfg: WorkerRuntimeConfig, listenPort = 8787): string {
  const safeName = cfg.name.replace(/[^a-zA-Z0-9_-]/g, "_");
  const flags = (cfg.compatibilityFlags || []).map((f) => `"${f}"`).join(", ");
  const envBindings = Object.entries(cfg.bindings || {})
    .filter(([, b]) => b.type === "ENV" || b.type === "SECRETS")
    .map(([key, b]) => `    (name = "${key}", text = "${String(b.value || "").replaceAll('"', '\\"')}")`)
    .join(",\n");

  return `using Workerd = import "/workerd/workerd.capnp";

const config :Workerd.Config = (
  services = [
    (name = "${safeName}", worker = .${safeName}Worker),
  ],
  sockets = [
    ( name = "http",
      address = "127.0.0.1:${listenPort}",
      http = (),
      service = "${safeName}"
    ),
  ]
);

const ${safeName}Worker :Workerd.Worker = (
  modules = [
    (name = "worker.mjs", esModule = embed "${cfg.entrypointPath}")
  ],
  compatibilityDate = "${cfg.compatibilityDate}",
  compatibilityFlags = [${flags}],
  bindings = [
${envBindings}
  ]
);
`;
}

export class WorkerdRuntimeManager implements WorkerRuntimeAdapter {
  readonly kind: RuntimeKind = "workerd";
  private binaryPath: string;
  private workDir: string;

  constructor(options?: { binaryPath?: string; workDir?: string }) {
    this.binaryPath = options?.binaryPath || process.env.WORKERD_BIN || "/usr/local/bin/workerd";
    this.workDir = options?.workDir || "./storage/workerd";
  }

  validateConfig(cfg: WorkerRuntimeConfig): { ok: true } | { ok: false; error: string } {
    if (!cfg.name || !/^[a-zA-Z0-9_-]+$/.test(cfg.name)) {
      return { ok: false, error: "Invalid worker name" };
    }
    if (!COMPAT_DATE_RE.test(cfg.compatibilityDate)) {
      return { ok: false, error: "compatibilityDate must match YYYY-MM-DD" };
    }
    if (cfg.timeoutMs !== undefined && (cfg.timeoutMs < 50 || cfg.timeoutMs > 300_000)) {
      return { ok: false, error: "timeoutMs must be between 50 and 300000" };
    }
    return { ok: true };
  }

  generateConfig(cfg: WorkerRuntimeConfig, listenPort = 8787): string {
    const check = this.validateConfig(cfg);
    if (!check.ok) throw new Error(check.error);
    return generateWorkerdCapnp(cfg, listenPort);
  }

  writeConfigFile(cfg: WorkerRuntimeConfig, listenPort = 8787): string {
    fs.mkdirSync(this.workDir, { recursive: true });
    const outPath = path.join(this.workDir, `${cfg.name}.capnp`);
    fs.writeFileSync(outPath, this.generateConfig(cfg, listenPort), "utf8");
    return outPath;
  }

  async health(): Promise<RuntimeHealth> {
    const available = fs.existsSync(this.binaryPath);
    return {
      runtime: "workerd",
      status: available ? "ready" : "unavailable",
      binaryPath: this.binaryPath,
      detail: available
        ? "Workerd binary found"
        : "Workerd binary not installed; install pinned workerd release to enable isolated execution",
    };
  }
}

export class LegacyDenoAdapter implements WorkerRuntimeAdapter {
  readonly kind: RuntimeKind = "legacy-deno";

  validateConfig(cfg: WorkerRuntimeConfig): { ok: true } | { ok: false; error: string } {
    if (!cfg.name || !/^[a-zA-Z0-9_-]+$/.test(cfg.name)) {
      return { ok: false, error: "Invalid worker name" };
    }
    return { ok: true };
  }

  generateConfig(cfg: WorkerRuntimeConfig): string {
    return JSON.stringify({ runtime: "legacy-deno", entrypoint: cfg.entrypointPath }, null, 2);
  }

  async health(): Promise<RuntimeHealth> {
    return {
      runtime: "legacy-deno",
      status: "ready",
      detail: "Legacy in-process compatibility adapter",
    };
  }
}
