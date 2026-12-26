import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface AssetManifestEntry {
  path: string;
  size: number;
  sha256: string;
  etag: string;
}

export interface HeaderRule {
  pattern: string;
  headers: Record<string, string>;
}

export interface RedirectRule {
  from: string;
  to: string;
  status: number;
}

export function buildAssetManifest(projectDir: string): AssetManifestEntry[] {
  const entries: AssetManifestEntry[] = [];
  if (!fs.existsSync(projectDir)) return entries;

  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) throw new Error("Symbolic links are not supported in Pages artifacts");
      if (entry.isDirectory()) {
        walk(full);
      } else {
        const buf = fs.readFileSync(full);
        const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
        const rel = "/" + path.relative(projectDir, full).replaceAll(path.sep, "/");
        entries.push({
          path: rel,
          size: buf.length,
          sha256,
          etag: `"${sha256.slice(0, 16)}"`,
        });
      }
    }
  };

  walk(projectDir);
  return entries.sort((a, b) => a.path.localeCompare(b.path));
}

export function parseHeadersFile(content: string): HeaderRule[] {
  const rules: HeaderRule[] = [];
  let current: HeaderRule | null = null;

  for (const rawLine of content.split("\n")) {
    const line = rawLine.replace(/\r$/, "");
    if (!line.trim() || line.trim().startsWith("#")) continue;

    if (!line.startsWith(" ") && !line.startsWith("\t")) {
      current = { pattern: line.trim(), headers: {} };
      rules.push(current);
    } else if (current) {
      const idx = line.indexOf(":");
      if (idx > 0) {
        const key = line.slice(0, idx).trim();
        const val = line.slice(idx + 1).trim();
        if (key) current.headers[key] = val;
      }
    }
  }
  return rules;
}

export function parseRedirectsFile(content: string): RedirectRule[] {
  const rules: RedirectRule[] = [];
  for (const rawLine of content.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(/\s+/);
    if (parts.length >= 2) {
      const status = parts[2] ? Number(parts[2]) : 301;
      rules.push({
        from: parts[0],
        to: parts[1],
        status: Number.isFinite(status) ? status : 301,
      });
    }
  }
  return rules;
}

export function matchPattern(pattern: string, reqPath: string): boolean {
  if (pattern === "/*" || pattern === "*") return true;
  if (pattern.endsWith("/*")) {
    return reqPath.startsWith(pattern.slice(0, -1));
  }
  return pattern === reqPath;
}

export function resolveHeadersForPath(rules: HeaderRule[], reqPath: string): Record<string, string> {
  const merged: Record<string, string> = {};
  for (const r of rules) {
    if (matchPattern(r.pattern, reqPath)) {
      Object.assign(merged, r.headers);
    }
  }
  return merged;
}

export function resolveRedirectForPath(rules: RedirectRule[], reqPath: string): RedirectRule | null {
  for (const r of rules) {
    if (matchPattern(r.from, reqPath)) return r;
  }
  return null;
}
