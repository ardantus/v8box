import fs from "node:fs";
import path from "node:path";

export type DeploymentMode = "standalone-local" | "local-with-cloudflare" | "cloudflare-native";

export interface CloudflareConfig {
  enabled: boolean;
  mode: DeploymentMode;
  accountId?: string;
  zoneId?: string;
  hasToken: boolean;
  updatedAt?: string;
}

/**
 * M15: Optional Cloudflare Integration Provider.
 * Core V8Box works 100% standalone when disabled. Never exposes API tokens in config responses.
 */
export class CloudflareIntegrationManager {
  private filePath: string;
  private config: CloudflareConfig = {
    enabled: false,
    mode: "standalone-local",
    hasToken: false,
  };

  constructor(filePath = "./storage/cloudflare.json") {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      this.config = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as CloudflareConfig;
    } catch {
      // Ignore
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.config, null, 2), "utf8");
  }

  getSafeConfig(): CloudflareConfig {
    return { ...this.config };
  }

  configure(input: { enabled: boolean; mode: DeploymentMode; accountId?: string; zoneId?: string; hasToken?: boolean }): CloudflareConfig {
    this.config = {
      enabled: input.enabled,
      mode: input.mode,
      accountId: input.accountId?.trim() || undefined,
      zoneId: input.zoneId?.trim() || undefined,
      hasToken: Boolean(input.hasToken ?? this.config.hasToken),
      updatedAt: new Date().toISOString(),
    };
    this.save();
    return this.getSafeConfig();
  }

  async readInventory(resource: "accounts" | "zones" | "dns", token: string, fetchImpl: typeof fetch = fetch): Promise<unknown> {
    if (!this.config.enabled || !token.trim()) throw new Error("Cloudflare integration is disabled or missing credentials");
    let endpoint: string;
    if (resource === "accounts") endpoint = "accounts?per_page=50";
    else if (resource === "zones") endpoint = "zones?per_page=50";
    else if (resource === "dns") {
      if (!/^[0-9a-f]{32}$/i.test(this.config.zoneId || "")) throw new Error("A valid zone ID is required");
      endpoint = `zones/${this.config.zoneId}/dns_records?per_page=100`;
    } else throw new Error("Unsupported inventory");
    const response = await fetchImpl(`https://api.cloudflare.com/client/v4/${endpoint}`, {
      headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(10000), redirect: "error",
    });
    const body = await response.json() as { success?: boolean; result?: unknown; result_info?: unknown };
    if (!response.ok || !body.success) throw new Error(`Cloudflare inventory returned HTTP ${response.status}`);
    return { items: body.result, pagination: body.result_info };
  }

  async verifyToken(apiToken: string, fetchImpl: typeof fetch = fetch): Promise<{ ok: boolean; status?: string; error?: string }> {
    if (!apiToken.trim()) return { ok: false, error: "Cloudflare API token is required" };
    try {
      const res = await fetchImpl("https://api.cloudflare.com/client/v4/user/tokens/verify", {
        headers: { Authorization: `Bearer ${apiToken.trim()}` },
      });
      const json = (await res.json()) as { success?: boolean; result?: { status?: string }; errors?: Array<{ message: string }> };
      if (!json.success) {
        return { ok: false, error: json.errors?.[0]?.message || `HTTP ${res.status}` };
      }
      return { ok: true, status: json.result?.status || "active" };
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  }
}
