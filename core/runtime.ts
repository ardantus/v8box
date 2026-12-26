import fs from "node:fs";
import { Buffer } from "node:buffer";
import path from "node:path";
import process from "node:process";
import os from "node:os";
import { spawn } from "node:child_process";
import ts from "typescript";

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
  const safeName = "worker_" + cfg.name.replace(/[^a-zA-Z0-9_]/g, "_");
  const flags = (cfg.compatibilityFlags || []).map(f => JSON.stringify(f)).join(", ");
  const envBindings = Object.entries(cfg.bindings || {})
    .filter(([, b]) => b.type === "ENV" || b.type === "SECRETS")
    .map(([key], index) => `    (name = ${JSON.stringify(key)}, fromEnvironment = "V8BOX_BINDING_${index}")`)
    .join(",\n");
  return `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "${safeName}", worker = .workerService),
    (name = "outbound", network = (allow = ${cfg.allowEgress ? '["public"]' : '[]'})),
  ],
  sockets = [(name = "http", address = "127.0.0.1:${listenPort}", http = (), service = "${safeName}")],
);
const workerService :Workerd.Worker = (
  modules = [(name = "worker.mjs", esModule = embed ${JSON.stringify(cfg.entrypointPath)})],
  compatibilityDate = "${cfg.compatibilityDate}",
  compatibilityFlags = [${flags}],
  globalOutbound = "outbound",
  limits = (memoryMb = ${cfg.maxMemoryMb ?? 64}),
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
  private active = 0;

  constructor(options?: { binaryPath?: string; workDir?: string }) {
    this.binaryPath = options?.binaryPath || process.env.WORKERD_BIN || path.resolve(`node_modules/@cloudflare/workerd-${process.platform}-${process.arch === "x64" ? "64" : process.arch}/bin/workerd${process.platform === "win32" ? ".exe" : ""}`);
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
    if (cfg.maxMemoryMb !== undefined && (!Number.isInteger(cfg.maxMemoryMb) || cfg.maxMemoryMb < 16 || cfg.maxMemoryMb > 512)) {
      return { ok: false, error: "maxMemoryMb must be an integer between 16 and 512" };
    }
    if (Object.keys(cfg.bindings || {}).some(k => !/^[A-Z_][A-Z0-9_]*$/i.test(k))) return { ok: false, error: "Invalid binding name" };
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

  /** One bounded isolated invocation. No control-plane environment, cookie, or filesystem binding. */
  async execute(cfg: WorkerRuntimeConfig, source: string, request: Request): Promise<Response> {
    if (this.active >= 8) return new Response("Worker concurrency limit reached", { status: 503 });
    const checked = this.validateConfig(cfg);
    if (!checked.ok) throw new Error(checked.error);
    const bindings = Object.values(cfg.bindings || {});
    if (bindings.some(b => b.type !== "ENV" && b.type !== "SECRETS"))
      throw new Error("This Workerd adapter supports ENV and SECRETS bindings only; other bindings are not implemented");
    if (!fs.existsSync(this.binaryPath)) throw new Error("Workerd binary unavailable");
    if (Buffer.byteLength(source) > 1024 * 1024) throw new Error("Worker source exceeds 1 MiB");
    this.active++;
    let dir: string | undefined;
    let child: ReturnType<typeof spawn> | undefined;
    const abort = new AbortController();
    const timer = setTimeout(() => abort.abort(), cfg.timeoutMs ?? 10000);
    try {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-workerd-"));
      const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 }, reportDiagnostics: true });
      if (code.diagnostics?.some(d => d.category === ts.DiagnosticCategory.Error))
        throw new Error("Worker TypeScript could not be transpiled");
      fs.writeFileSync(path.join(dir, "worker.mjs"), code.outputText, { mode: 0o600 });
      fs.writeFileSync(path.join(dir, "config.capnp"), this.generateConfig({ ...cfg, entrypointPath: "worker.mjs" }, 0), { mode: 0o600 });
      const env: Record<string, string> = { PATH: process.env.PATH || "/usr/bin:/bin" };
      bindings.forEach((b, i) => env[`V8BOX_BINDING_${i}`] = b.value ?? "");
      child = spawn(path.resolve(this.binaryPath), ["serve", path.join(dir, "config.capnp"), "--control-fd", "1"], { env, stdio: ["ignore", "pipe", "ignore"] });
      const proc = child;
      const port = await new Promise<number>((resolve, reject) => {
        let buf = "";
        const fail = () => reject(new Error("Workerd startup timed out"));
        abort.signal.addEventListener("abort", fail, { once: true });
        proc.on("error", () => reject(new Error("Workerd failed to start")));
        proc.on("exit", () => reject(new Error("Workerd exited before becoming ready")));
        proc.stdout!.on("data", chunk => {
          buf += chunk.toString();
          if (buf.length > 8192) return reject(new Error("Invalid Workerd control response"));
          const lines = buf.split("\n");
          buf = lines.pop() ?? "";
          for (const line of lines) {
            try { const m = JSON.parse(line); if (m.event === "listen" && m.socket === "http" && Number.isInteger(m.port)) resolve(m.port); }
            catch { /* ignore unrelated control lines */ }
          }
        });
      });
      const headers = new Headers(request.headers);
      for (const key of ["host", "connection", "content-length", "transfer-encoding", "x-forwarded-for", "x-forwarded-proto", "x-real-ip"]) headers.delete(key);
      const cookie = headers.get("cookie");
      if (cookie) {
        const filtered = cookie.split(";").filter(v => !v.trim().startsWith("admin_session=")).join(";");
        if (filtered) headers.set("cookie", filtered); else headers.delete("cookie");
      }
      const url = new URL(request.url);
      const body = ["GET", "HEAD"].includes(request.method) ? undefined : await readBounded(request.body, 8 * 1024 * 1024);
      const resp = await fetch(`http://127.0.0.1:${port}${url.pathname}${url.search}`, { method: request.method, headers, body, redirect: "manual", signal: abort.signal });
      const responseBody = await readBounded(resp.body, 8 * 1024 * 1024);
      const responseHeaders = new Headers(resp.headers);
      for (const key of ["connection", "transfer-encoding", "content-length", "content-encoding", "set-cookie"]) responseHeaders.delete(key);
      return new Response([204, 205, 304].includes(resp.status) || request.method === "HEAD" ? null : responseBody, { status: resp.status, headers: responseHeaders });
    } catch (err) {
      if (abort.signal.aborted) return new Response("Worker execution timed out", { status: 504 });
      throw err;
    } finally {
      clearTimeout(timer);
      if (child && child.exitCode === null) child.kill("SIGKILL");
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
      this.active--;
    }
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


async function readBounded(stream: ReadableStream<Uint8Array> | null, max: number): Promise<Uint8Array> {
  if (!stream) return new Uint8Array();
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      length += part.value.byteLength;
      if (length > max) { await reader.cancel(); throw new Error("Worker request/response too large"); }
      chunks.push(part.value);
    }
  } finally { reader.releaseLock(); }
  const result = new Uint8Array(length);
  let offset = 0;
  for (const c of chunks) { result.set(c, offset); offset += c.length; }
  return result;
}
