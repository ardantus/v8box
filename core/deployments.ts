import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface DeploymentConfigSnapshot {
  compatibilityDate?: string;
  compatibilityFlags?: string[];
  bindingRefs?: Array<{ name: string; type: string; target?: string }>;
}

export interface TrafficSplitEntry {
  deploymentId: string;
  weight: number;
}

export interface DeploymentRecord {
  id: string;
  projectId: string;
  targetType: "worker" | "pages";
  targetName: string;
  version: number;
  environment: "preview" | "production";
  checksum: string;
  artifactPath: string;
  sourceCommit?: string;
  configSnapshot?: DeploymentConfigSnapshot;
  creator: string;
  status: "active" | "inactive" | "rolled_back" | "failed";
  createdAt: string;
}

/**
 * M13/M02: Immutable Deployment Versioning, Preview Promotion, Canary Routing & Atomic Rollback.
 */
export class DeploymentStore {
  private deployments: DeploymentRecord[] = [];
  private trafficSplits: Record<string, TrafficSplitEntry[]> = {};
  private filePath: string;
  private splitsPath: string;
  private artifactsDir: string;

  constructor(filePath = "./storage/deployments.json", artifactsDir = "./storage/artifacts") {
    this.filePath = filePath;
    this.splitsPath = filePath.replace(/\.json$/, ".splits.json");
    this.artifactsDir = artifactsDir;
    this.load();
  }

  private load(): void {
    if (fs.existsSync(this.filePath)) {
      try {
        this.deployments = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as DeploymentRecord[];
      } catch {
        this.deployments = [];
      }
    }
    if (fs.existsSync(this.splitsPath)) {
      try {
        this.trafficSplits = JSON.parse(fs.readFileSync(this.splitsPath, "utf8")) as Record<string, TrafficSplitEntry[]>;
      } catch {
        this.trafficSplits = {};
      }
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath + ".tmp", JSON.stringify(this.deployments, null, 2), "utf8");
    fs.renameSync(this.filePath + ".tmp", this.filePath);
    fs.writeFileSync(this.splitsPath + ".tmp", JSON.stringify(this.trafficSplits, null, 2), "utf8");
    fs.renameSync(this.splitsPath + ".tmp", this.splitsPath);
  }

  create(params: {
    projectId: string;
    targetType: "worker" | "pages";
    targetName: string;
    content: string | Uint8Array;
    environment?: "preview" | "production";
    sourceCommit?: string;
    configSnapshot?: DeploymentConfigSnapshot;
    creator?: string;
  }): DeploymentRecord {
    if (!/^[a-zA-Z0-9_-]+(?:\.ts)?$/.test(params.targetName) || !["worker","pages"].includes(params.targetType)) throw new Error("Invalid deployment target");
    const existing = this.deployments.filter(
      (d) => d.projectId === params.projectId && d.targetType === params.targetType && d.targetName === params.targetName,
    );
    const version = existing.length + 1;
    const id = crypto.randomUUID();
    const buf = typeof params.content === "string" ? Buffer.from(params.content, "utf8") : params.content;
    const checksum = crypto.createHash("sha256").update(buf).digest("hex");

    const dir = path.join(this.artifactsDir, id);
    fs.mkdirSync(dir, { recursive: true });
    const artifactPath = path.join(dir, `v${version}-${checksum.slice(0, 8)}.artifact`);
    fs.writeFileSync(artifactPath, buf);

    const env = params.environment || "production";
    if (env === "production") {
      for (const d of existing) {
        if (d.environment === "production" && d.status === "active") d.status = "inactive";
      }
    }

    const rec: DeploymentRecord = {
      id,
      projectId: params.projectId,
      targetType: params.targetType,
      targetName: params.targetName,
      version,
      environment: env,
      checksum,
      artifactPath,
      sourceCommit: params.sourceCommit,
      configSnapshot: params.configSnapshot,
      creator: params.creator || "admin",
      status: "active",
      createdAt: new Date().toISOString(),
    };
    this.deployments.push(rec);
    this.save();
    return rec;
  }

  list(projectId?: string): DeploymentRecord[] {
    return this.deployments
      .filter((d) => !projectId || d.projectId === projectId)
      .slice()
      .reverse();
  }

  getActive(projectId: string, targetName: string): DeploymentRecord | null {
    return (
      this.deployments.find(
        (d) =>
          d.projectId === projectId &&
          d.targetName === targetName &&
          d.environment === "production" &&
          d.status === "active",
      ) || null
    );
  }

  readArtifact(deploymentId: string): { record: DeploymentRecord; content: Uint8Array } {
    const record = this.deployments.find(d => d.id === deploymentId);
    if (!record) throw new Error("Deployment not found");
    const file = fs.realpathSync(record.artifactPath);
    if (!file.startsWith(fs.realpathSync(this.artifactsDir) + path.sep)) throw new Error("Unsafe artifact path");
    const content = fs.readFileSync(file);
    if (crypto.createHash("sha256").update(content).digest("hex") !== record.checksum) throw new Error("Artifact checksum mismatch");
    return { record, content };
  }

  rollback(deploymentId: string): DeploymentRecord {
    const target = this.deployments.find((d) => d.id === deploymentId);
    if (!target) throw new Error("Deployment not found");

    for (const d of this.deployments) {
      if (d.projectId === target.projectId && d.targetType === target.targetType && d.targetName === target.targetName && d.environment === "production" && d.status === "active") {
        d.status = "rolled_back";
      }
    }
    target.environment = "production";
    target.status = "active";
    this.save();
    return target;
  }

  setTrafficSplit(projectId: string, targetName: string, entries: TrafficSplitEntry[]): TrafficSplitEntry[] {
    if (!entries.length) {
      delete this.trafficSplits[`${projectId}:${targetName}`];
      this.save();
      return [];
    }
    const sum = entries.reduce((acc, e) => acc + e.weight, 0);
    if (sum !== 100 || entries.some((e) => !Number.isInteger(e.weight) || e.weight < 0 || e.weight > 100)) {
      throw new Error("Traffic split weights must be integers summing to 100");
    }
    for (const e of entries) {
      const dep = this.deployments.find((d) => d.id === e.deploymentId && d.projectId === projectId && d.targetName === targetName);
      if (!dep || dep.status === "failed") throw new Error(`Deployment ${e.deploymentId} is not ready for traffic`);
    }
    this.trafficSplits[`${projectId}:${targetName}`] = entries;
    this.save();
    return entries;
  }

  getTrafficSplit(projectId: string, targetName: string): TrafficSplitEntry[] {
    return this.trafficSplits[`${projectId}:${targetName}`] || [];
  }

  resolveDeployment(projectId: string, targetName: string, affinityKey?: string): DeploymentRecord | null {
    const split = this.trafficSplits[`${projectId}:${targetName}`];
    if (split && split.length > 0) {
      let bucket: number;
      if (affinityKey) {
        const hash = crypto.createHash("sha256").update(affinityKey).digest();
        bucket = hash.readUInt32BE(0) % 100;
      } else {
        bucket = crypto.randomInt(0, 100);
      }
      let cursor = 0;
      for (const entry of split) {
        cursor += entry.weight;
        if (bucket < cursor) {
          const dep = this.deployments.find((d) => d.id === entry.deploymentId);
          if (dep) return dep;
        }
      }
    }
    return this.getActive(projectId, targetName);
  }

  delete(deploymentId: string): boolean {
    const idx = this.deployments.findIndex((d) => d.id === deploymentId);
    if (idx === -1) return false;
    const candidate = this.deployments[idx];
    if (candidate.environment === "production" && candidate.status === "active") {
      throw new Error("Cannot delete active production deployment");
    }
    const referencedByCanary = Object.values(this.trafficSplits).some((entries) =>
      entries.some((e) => e.deploymentId === deploymentId && e.weight > 0),
    );
    if (referencedByCanary) {
      throw new Error("Cannot delete deployment referenced by active canary traffic split");
    }
    const [removed] = this.deployments.splice(idx, 1);
    if (removed?.artifactPath && fs.existsSync(removed.artifactPath)) {
      try {
        const realArtifact = fs.realpathSync(removed.artifactPath);
        const realDir = fs.realpathSync(this.artifactsDir);
        if (realArtifact.startsWith(realDir + path.sep)) {
          fs.rmSync(realArtifact, { force: true });
        }
      } catch {
        // ignore cleanup errors
      }
    }
    this.save();
    return true;
  }
}
