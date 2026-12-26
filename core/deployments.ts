import { Buffer } from "node:buffer";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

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
  creator: string;
  status: "active" | "inactive" | "rolled_back" | "failed";
  createdAt: string;
}

/**
 * M13: Immutable Deployment Versioning, Preview Promotion & Atomic Rollback.
 */
export class DeploymentStore {
  private deployments: DeploymentRecord[] = [];
  private filePath: string;
  private artifactsDir: string;

  constructor(filePath = "./storage/deployments.json", artifactsDir = "./storage/artifacts") {
    this.filePath = filePath;
    this.artifactsDir = artifactsDir;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      this.deployments = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as DeploymentRecord[];
    } catch {
      this.deployments = [];
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(this.deployments, null, 2), "utf8");
  }

  create(params: {
    projectId: string;
    targetType: "worker" | "pages";
    targetName: string;
    content: string | Buffer;
    environment?: "preview" | "production";
    sourceCommit?: string;
    creator?: string;
  }): DeploymentRecord {
    const existing = this.deployments.filter(
      (d) => d.projectId === params.projectId && d.targetName === params.targetName,
    );
    const version = existing.length + 1;
    const id = crypto.randomUUID();
    const buf = typeof params.content === "string" ? Buffer.from(params.content, "utf8") : params.content;
    const checksum = crypto.createHash("sha256").update(buf).digest("hex");

    const dir = path.join(this.artifactsDir, params.targetName);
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

  rollback(deploymentId: string): DeploymentRecord {
    const target = this.deployments.find((d) => d.id === deploymentId);
    if (!target) throw new Error("Deployment not found");

    for (const d of this.deployments) {
      if (d.projectId === target.projectId && d.targetName === target.targetName && d.status === "active") {
        d.status = "rolled_back";
      }
    }
    target.environment = "production";
    target.status = "active";
    this.save();
    return target;
  }
}
