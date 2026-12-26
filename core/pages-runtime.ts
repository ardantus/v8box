import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import JSZip from "jszip";
import { validateZipEntries } from "./security.ts";
import { buildAssetManifest, parseHeadersFile, parseRedirectsFile, resolveHeadersForPath, resolveRedirectForPath } from "./pages.ts";

const MAX_BYTES = 100 * 1024 * 1024;
function safeFile(root: string, relative: string) {
  const candidate = path.resolve(root, relative.replace(/^\/+/, ""));
  if (!candidate.startsWith(path.resolve(root) + path.sep)) throw new Error("Unsafe asset path");
  return candidate;
}

export async function snapshotPages(root: string): Promise<Uint8Array> {
  const zip = new JSZip();
  const manifest = buildAssetManifest(root);
  if (manifest.length > 1000 || manifest.reduce((sum, e) => sum + e.size, 0) > MAX_BYTES) throw new Error("Pages project exceeds snapshot limits");
  for (const e of manifest) zip.file(e.path.slice(1), fs.readFileSync(safeFile(root, e.path)));
  return zip.generateAsync({ type: "uint8array", compression: "DEFLATE" });
}

export async function installPages(root: string, archive: Uint8Array): Promise<void> {
  if (archive.byteLength > MAX_BYTES) throw new Error("ZIP exceeds upload limit");
  const zip = await JSZip.loadAsync(archive);
  const entries = Object.entries(zip.files);
  const meta = entries.map(([name, e]) => ({
    name: (e as any).unsafeOriginalName || name,
    dir: e.dir,
    size: Number((e as any)._data?.uncompressedSize ?? 0),
  }));
  const checked = validateZipEntries(meta);
  if (!checked.ok) throw new Error(checked.error);
  // JSZip sanitizes names; reject an original path that was changed.
  for (const [name, e] of entries) if ((e as any).unsafeOriginalName && (e as any).unsafeOriginalName !== name) throw new Error("Unsafe archive entry");
  fs.mkdirSync(path.dirname(root), { recursive: true });
  const stage = fs.mkdtempSync(path.join(path.dirname(root), ".v8stage-"));
  const previous = `${root}.old-${crypto.randomUUID()}`;
  let oldMoved = false;
  try {
    let total = 0;
    for (const [name, e] of entries) {
      if (e.dir) continue;
      const data = await e.async("uint8array");
      total += data.length;
      if (total > MAX_BYTES) throw new Error("ZIP exceeds expanded size limit");
      const dest = safeFile(stage, name);
      fs.mkdirSync(path.dirname(dest), { recursive: true });
      fs.writeFileSync(dest, data);
    }
    if (fs.existsSync(root)) { fs.renameSync(root, previous); oldMoved = true; }
    try { fs.renameSync(stage, root); }
    catch (e) { if (oldMoved) { fs.renameSync(previous, root); oldMoved = false; } throw e; }
    if (oldMoved) fs.rmSync(previous, { recursive: true, force: true });
  } finally { fs.rmSync(stage, { recursive: true, force: true }); }
}

export function serveStaticPage(root: string, rawPath: string, request: Request, mimeFor: (ext: string) => string): Response {
  if (!fs.existsSync(root)) return new Response("Not found", { status: 404 });
  try {
    let reqPath = decodeURIComponent(rawPath);
    if (reqPath.includes("\\") || reqPath.includes("\0") || reqPath.split("/").includes("..")) return new Response("Invalid path", { status: 400 });
    if (["_headers","_redirects"].includes(reqPath.split("/").at(-1) || "")) return new Response("Not found", { status: 404 });
    const rules = (filename: string) => {
      const p = safeFile(root, filename);
      return fs.existsSync(p) ? fs.readFileSync(p, "utf8").slice(0, 65536) : "";
    };
    const redirect = resolveRedirectForPath(parseRedirectsFile(rules("_redirects")), reqPath);
    if (redirect && [301, 302, 303, 307, 308].includes(redirect.status)) {
      if (!/^\/(?!\/)/.test(redirect.to) && !/^https?:\/\//.test(redirect.to)) return new Response("Invalid redirect", { status: 500 });
      return new Response(null, { status: redirect.status, headers: { Location: redirect.to } });
    }
    if (redirect?.status === 200 && /^\/(?!\/)/.test(redirect.to)) reqPath = redirect.to;
    let candidate = safeFile(root, reqPath === "/" ? "index.html" : reqPath);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isDirectory()) candidate = path.join(candidate, "index.html");
    let status = 200;
    if (!fs.existsSync(candidate)) { candidate = safeFile(root, "404.html"); status = 404; }
    if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile() || !fs.realpathSync(candidate).startsWith(fs.realpathSync(root) + path.sep)) return new Response("Not found", { status: 404 });
    const data = fs.readFileSync(candidate);
    const headers = new Headers({ "Content-Type": mimeFor(path.extname(candidate)), "ETag": '"' + crypto.createHash("sha256").update(data).digest("hex") + '"', "Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff" });
    for (const [name, value] of Object.entries(resolveHeadersForPath(parseHeadersFile(rules("_headers")), rawPath))) {
      if (!["set-cookie","connection","content-length","transfer-encoding","etag","location"].includes(name.toLowerCase())) headers.set(name, value);
    }
    if (status === 200 && (request.headers.get("if-none-match") || "").split(",").map(v => v.trim()).some(v => v === "*" || v === headers.get("etag"))) return new Response(null, { status: 304, headers });
    return new Response(request.method === "HEAD" ? null : data, { status, headers });
  } catch { return new Response("Invalid asset request", { status: 400 }); }
}
