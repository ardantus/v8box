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
