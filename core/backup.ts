import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface BackupManifest {
  id: string;
  createdAt: string;
  sourceDir: string;
  files: Array<{ relPath: string; size: number; sha256: string }>;
  totalBytes: number;
}

/**
 * M17: Private-Server Backup & Restore Manager with SHA-256 manifest verification.
 */
export class BackupManager {
  private backupsDir: string;

  constructor(backupsDir = "./storage/backups") {
    this.backupsDir = backupsDir;
    fs.mkdirSync(this.backupsDir, { recursive: true });
  }

  createBackup(sourcePaths: { label: string; dir: string; exclude?: string[]; sqliteSnapshot?: boolean }[]): BackupManifest {
    const id = `v8box-backup-${new Date().toISOString().replace(/[:.]/g, "-")}-${crypto.randomBytes(3).toString("hex")}`;
    const destRoot = path.join(this.backupsDir, id);
    fs.mkdirSync(destRoot, { recursive: true });

    const files: BackupManifest["files"] = [];
    let totalBytes = 0;

    for (const src of sourcePaths) {
      if (!fs.existsSync(src.dir)) continue;
      const walk = (curr: string) => {
        for (const entry of fs.readdirSync(curr, { withFileTypes: true })) {
          const full = path.join(curr, entry.name);
          const relative = path.relative(src.dir, full).replaceAll(path.sep, "/");
          if (entry.isSymbolicLink() || src.exclude?.includes(relative) || /(?:-wal|-shm|-journal)$/.test(entry.name)) continue;
          if (entry.isDirectory()) {
            if (entry.name === "backups") continue;
            walk(full);
          } else {
            const rel = path.join(src.label, path.relative(src.dir, full)).replaceAll(path.sep, "/");
            const out = path.join(destRoot, "data", rel);
            fs.mkdirSync(path.dirname(out), { recursive: true });
            if (src.sqliteSnapshot && /\.(?:sqlite|db)$/.test(entry.name) && (!relative.includes("/") || relative.startsWith("d1/"))) {
              const db = new DatabaseSync(full, { readOnly: true });
              try { db.prepare("VACUUM INTO ?").run(out); } finally { db.close(); }
            } else fs.copyFileSync(full,out);
            const buf = fs.readFileSync(out);
            const sha256 = crypto.createHash("sha256").update(buf).digest("hex");
            files.push({ relPath: rel, size: buf.length, sha256 });
            totalBytes += buf.length;
          }
        }
      };
      walk(src.dir);
    }

    const manifest: BackupManifest = {
      id,
      createdAt: new Date().toISOString(),
      sourceDir: sourcePaths.map((s) => s.label).join(","),
      files,
      totalBytes,
    };
    fs.writeFileSync(path.join(destRoot, "manifest.json"), JSON.stringify(manifest, null, 2), "utf8");
    return manifest;
  }

  listBackups(): BackupManifest[] {
    if (!fs.existsSync(this.backupsDir)) return [];
    const list: BackupManifest[] = [];
    for (const entry of fs.readdirSync(this.backupsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const mp = path.join(this.backupsDir, entry.name, "manifest.json");
      if (fs.existsSync(mp)) {
        list.push(JSON.parse(fs.readFileSync(mp, "utf8")) as BackupManifest);
      }
    }
    return list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  verifyBackup(backupId: string): { ok: boolean; checked: number; mismatches: string[] } {
    if (!/^v8box-backup-[a-zA-Z0-9-]+$/.test(backupId)) return { ok:false,checked:0,mismatches:["Invalid backup ID"] };
    const root = path.join(this.backupsDir, backupId);
    const mp = path.join(root, "manifest.json");
    if (!fs.existsSync(mp)) return { ok: false, checked: 0, mismatches: ["manifest.json missing"] };

    const manifest = JSON.parse(fs.readFileSync(mp, "utf8")) as BackupManifest;
    const mismatches: string[] = [];

    for (const f of manifest.files) {
      const base = path.resolve(root,"data");
      const fp = path.resolve(base,f.relPath);
      if (!fp.startsWith(base + path.sep)) { mismatches.push("Invalid manifest path"); continue; }
      if (!fs.existsSync(fp) || !fs.realpathSync(fp).startsWith(fs.realpathSync(base)+path.sep)) {
        mismatches.push(`missing: ${f.relPath}`);
        continue;
      }
      const actual = crypto.createHash("sha256").update(fs.readFileSync(fp)).digest("hex");
      if (actual !== f.sha256) mismatches.push(`checksum mismatch: ${f.relPath}`);
    }
    return { ok: mismatches.length === 0, checked: manifest.files.length, mismatches };
  }

  restoreBackup(backupId: string, targetRoot: string): { restoredFiles: number } {
    if (fs.existsSync(targetRoot) && fs.readdirSync(targetRoot).length) throw new Error("Restore target must be an empty isolated directory");
    const check = this.verifyBackup(backupId);
    if (!check.ok) throw new Error(`Backup verification failed: ${check.mismatches.join(", ")}`);

    const root = path.join(this.backupsDir, backupId);
    const manifest = JSON.parse(fs.readFileSync(path.join(root, "manifest.json"), "utf8")) as BackupManifest;
    for (const f of manifest.files) {
      const src = path.join(root, "data", f.relPath);
      const dst = path.join(targetRoot, f.relPath);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(src, dst);
    }
    return { restoredFiles: manifest.files.length };
  }

  deleteBackup(backupId: string): boolean {
    if (!/^v8box-backup-[a-zA-Z0-9-]+$/.test(backupId)) return false;
    const base = path.resolve(this.backupsDir);
    const root = path.resolve(base, backupId);
    if (!root.startsWith(base + path.sep) || !fs.existsSync(root)) return false;
    fs.rmSync(root, { recursive: true, force: true });
    return true;
  }
}
