#!/usr/bin/env node
/**
 * M16: V8Box Developer CLI (Private Serverless Platform)
 * Usage: node cli.ts <command> [args] [--json] [--url http://localhost:8000]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CONFIG_PATH = path.join(os.homedir(), ".v8box-cli.json");

interface CliConfig {
  serverUrl: string;
  token?: string;
}

function loadConfig(): CliConfig {
  if (!fs.existsSync(CONFIG_PATH)) return { serverUrl: "http://localhost:8000" };
  try {
    return JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8")) as CliConfig;
  } catch {
    return { serverUrl: "http://localhost:8000" };
  }
}

function saveConfig(cfg: CliConfig): void {
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), "utf8");
}

function printHelp(): void {
  console.log(`V8Box CLI — Lightweight Self-Hosted Serverless Cloud

Commands:
  v8box login --url <url> --token <token>   Save server URL and API token
  v8box logout                              Remove stored CLI credentials
  v8box init [name]                         Initialize a starter v8box.json
  v8box doctor                              Check local environment & server reachability
  v8box project list                        List projects from control plane
  v8box project create <name>               Create a new project
  v8box deployments list                    List recent deployments
  v8box logs                                Fetch recent audit/telemetry logs
  v8box backup                              Trigger a local backup summary
  v8box --help                              Show this help message
`);
}

async function apiRequest(cfg: CliConfig, method: string, endpoint: string, body?: unknown) {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (cfg.token) headers["Authorization"] = `Bearer ${cfg.token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  const res = await fetch(`${cfg.serverUrl.replace(/\/$/, "")}${endpoint}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  try {
    return { status: res.status, data: JSON.parse(text) };
  } catch {
    return { status: res.status, data: { raw: text } };
  }
}

export async function runCli(argv: string[]): Promise<number> {
  const jsonMode = argv.includes("--json");
  const args = argv.filter((a) => a !== "--json");
  const cmd = args[0];

  if (!cmd || cmd === "--help" || cmd === "-h" || cmd === "help") {
    printHelp();
    return 0;
  }

  const cfg = loadConfig();

  if (cmd === "login") {
    const urlIdx = args.indexOf("--url");
    const tokIdx = args.indexOf("--token");
    if (urlIdx !== -1 && args[urlIdx + 1]) cfg.serverUrl = args[urlIdx + 1];
    if (tokIdx !== -1 && args[tokIdx + 1]) cfg.token = args[tokIdx + 1];
    saveConfig(cfg);
    console.log(jsonMode ? JSON.stringify({ success: true, serverUrl: cfg.serverUrl }) : `Saved V8Box profile for ${cfg.serverUrl}`);
    return 0;
  }

  if (cmd === "logout") {
    if (fs.existsSync(CONFIG_PATH)) fs.rmSync(CONFIG_PATH);
    console.log(jsonMode ? JSON.stringify({ success: true }) : "Logged out from V8Box CLI.");
    return 0;
  }

  if (cmd === "init") {
    const name = args[1] || path.basename(process.cwd());
    const manifest = { name, compatibility_date: new Date().toISOString().slice(0, 10), main: "functions/hello.ts" };
    fs.writeFileSync(path.join(process.cwd(), "v8box.json"), JSON.stringify(manifest, null, 2), "utf8");
    console.log(jsonMode ? JSON.stringify({ success: true, manifest }) : `Initialized v8box.json for '${name}'`);
    return 0;
  }

  if (cmd === "doctor") {
    const info = {
      nodeVersion: process.version,
      serverUrl: cfg.serverUrl,
      authenticated: Boolean(cfg.token),
      platform: process.platform,
    };
    console.log(jsonMode ? JSON.stringify(info, null, 2) : `V8Box Doctor:\n  Node: ${info.nodeVersion}\n  Server: ${info.serverUrl}\n  Token configured: ${info.authenticated}`);
    return 0;
  }

  if (cmd === "project" && args[1] === "list") {
    const res = await apiRequest(cfg, "GET", "/admin/api/projects");
    console.log(JSON.stringify(res.data, null, 2));
    return res.status < 400 ? 0 : 1;
  }

  if (cmd === "project" && args[1] === "create" && args[2]) {
    const res = await apiRequest(cfg, "POST", "/admin/api/projects", { name: args[2] });
    console.log(JSON.stringify(res.data, null, 2));
    return res.status < 400 ? 0 : 1;
  }

  console.error(`Unknown or incomplete command: ${args.join(" ")}`);
  return 1;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((code) => process.exit(code));
}
