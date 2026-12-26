#!/usr/bin/env node
/**
 * M16: V8Box Developer CLI (Private Serverless Platform)
 * Usage: node cli.ts <command> [args] [--json] [--url http://localhost:8000]
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CONFIG_PATH = process.env.V8BOX_CLI_CONFIG || path.join(os.homedir(), ".v8box-cli.json");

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
  fs.mkdirSync(path.dirname(CONFIG_PATH), { recursive: true });
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2), { encoding: "utf8", mode: 0o600 });
  fs.chmodSync(CONFIG_PATH,0o600);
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
  v8box deploy worker <name> <file>         Upload Worker source
  v8box deploy pages <name> <zip>           Deploy static ZIP
  v8box deployments list                    List recent deployments
  v8box rollback <id>                      Activate a stored artifact
  v8box logs                                Fetch recent audit/telemetry logs
  v8box backup                              Create local backup
  v8box backup verify <id>                  Verify backup checksums
  v8box restore-preview <id>                Restore into isolated directory
  v8box queue send <queue> <json>            Send message
  v8box queue pull <queue>                   Lease one message
  v8box queue ack <id> <leaseToken>          Acknowledge leased message
  v8box --help                              Show this help message
`);
}

async function apiRequest(cfg: CliConfig, method: string, endpoint: string, body?: unknown) {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (cfg.token) headers["Authorization"] = `Bearer ${cfg.token}`;
  const form = body instanceof FormData || body instanceof URLSearchParams;
  if (body !== undefined && !form) headers["Content-Type"] = "application/json";

  const res = await fetch(`${cfg.serverUrl.replace(/\/$/, "")}${endpoint}`, {
    method,
    headers,
    body: form ? body as FormData | URLSearchParams : body !== undefined ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(15000),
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
    try {
      const u=new URL(cfg.serverUrl);
      if (!["http:","https:"].includes(u.protocol) || u.username || u.password) throw new Error("Invalid server URL");
      if (!cfg.token) throw new Error("API token required");
      const result=await apiRequest(cfg,"GET","/admin/api/projects");
      if (result.status !== 200) throw new Error("Unable to authenticate against V8Box");
    } catch(e) { console.error(String(e)); return 1; }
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

  try {
    let result: Awaited<ReturnType<typeof apiRequest>> | undefined;
    if (cmd === "deploy" && args[2] && args[3]) {
      if (args[1] === "worker") {
        const name=args[2].replace(/\.ts$/,"");
        if (!/^[a-zA-Z0-9_-]+$/.test(name)) throw new Error("Invalid Worker name");
        result=await apiRequest(cfg,"POST","/admin/worker/"+name+".ts",new URLSearchParams({code:fs.readFileSync(args[3],"utf8")}));
      } else if(args[1]==="pages"){
        const form=new FormData();form.append("project_name",args[2]);form.append("file",new Blob([fs.readFileSync(args[3])]),"site.zip");
        result=await apiRequest(cfg,"POST","/admin/pages/upload",form);
      }
    } else if(cmd==="deployments" && args[1]==="list") result=await apiRequest(cfg,"GET","/admin/api/deployments");
    else if(cmd==="rollback" && args[1]) result=await apiRequest(cfg,"POST","/admin/api/deployments/"+encodeURIComponent(args[1])+"/rollback");
    else if(cmd==="logs") result=await apiRequest(cfg,"GET","/admin/api/audit");
    else if(cmd==="backup" && args[1]==="verify" && args[2]) result=await apiRequest(cfg,"GET","/admin/api/backups/"+encodeURIComponent(args[2])+"/verify");
    else if(cmd==="backup" && !args[1]) result=await apiRequest(cfg,"POST","/admin/api/backups");
    else if(cmd==="restore-preview" && args[1]) result=await apiRequest(cfg,"POST","/admin/api/backups/"+encodeURIComponent(args[1])+"/restore-preview");
    else if(cmd==="queue" && args[1]==="send" && args[2] && args[3]) result=await apiRequest(cfg,"POST","/admin/api/queues",{queue:args[2],body:JSON.parse(args[3])});
    else if(cmd==="queue" && args[1]==="pull" && args[2]) result=await apiRequest(cfg,"POST","/admin/api/queues/"+encodeURIComponent(args[2])+"/pull",{batchSize:1});
    else if(cmd==="queue" && args[1]==="ack" && args[2] && args[3]) result=await apiRequest(cfg,"POST","/admin/api/queues/"+encodeURIComponent(args[2])+"/ack",{leaseToken:args[3]});
    if (result) { console.log(JSON.stringify(result.data,null,2)); return result.status<400?0:1; }
  } catch(e) { console.error(String(e)); return 1; }
  console.error(`Unknown or incomplete command: ${args.join(" ")}`);
  return 1;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((code) => process.exit(code));
}
