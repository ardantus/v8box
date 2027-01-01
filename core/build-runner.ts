import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { verifyGitWebhookSignature, redactSecrets } from "./security.ts";
import type { DeploymentStore, DeploymentRecord } from "./deployments.ts";

export interface GitRepoConfig {
  id: string;
  projectId: string;
  targetType: "worker" | "pages";
  targetName: string;
  repoUrl: string;
  branch: string;
  entrypoint: string;
  webhookSecretHash: string;
  webhookSecretEnc?: string;
  createdAt: string;
}

export interface BuildJob {
  id: string;
  projectId: string;
  targetType: "worker" | "pages";
  targetName: string;
  repoUrl: string;
  branch: string;
  commitSha?: string;
  deliveryId?: string;
  status: "pending" | "building" | "ready" | "failed" | "cancelled";
  deploymentId?: string;
  logs: string[];
  error?: string;
  createdAt: string;
  finishedAt?: string;
}

/**
 * M02: Isolated Build Runner & Per-Project Git Webhook Pipeline.
 * Never runs root git pull; clones into disposable temp dir with timeout and redacted logs.
 */
export class BuildPipeline {
  private reposFile: string;
  private jobsFile: string;
  private repos: GitRepoConfig[] = [];
  private jobs: BuildJob[] = [];
  private seenDeliveries = new Map<string, number>();

  constructor(reposFile = "./storage/git-repos.json", jobsFile = "./storage/build-jobs.json") {
    this.reposFile = reposFile;
    this.jobsFile = jobsFile;
    this.load();
  }

  private load(): void {
    try {
      if (fs.existsSync(this.reposFile)) this.repos = JSON.parse(fs.readFileSync(this.reposFile, "utf8"));
    } catch { this.repos = []; }
    try {
      if (fs.existsSync(this.jobsFile)) this.jobs = JSON.parse(fs.readFileSync(this.jobsFile, "utf8"));
    } catch { this.jobs = []; }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.reposFile), { recursive: true });
    fs.writeFileSync(this.reposFile + ".tmp", JSON.stringify(this.repos, null, 2), "utf8");
    fs.renameSync(this.reposFile + ".tmp", this.reposFile);
    fs.writeFileSync(this.jobsFile + ".tmp", JSON.stringify(this.jobs.slice(-200), null, 2), "utf8");
    fs.renameSync(this.jobsFile + ".tmp", this.jobsFile);
  }

  registerRepo(params: {
    projectId: string;
    targetType: "worker" | "pages";
    targetName: string;
    repoUrl: string;
    branch?: string;
    entrypoint?: string;
    webhookSecret: string;
  }): GitRepoConfig {
    if (!params.repoUrl || /[;&|`$()]/.test(params.repoUrl)) throw new Error("Invalid repository URL");
    const rec: GitRepoConfig = {
      id: crypto.randomUUID(),
      projectId: params.projectId,
      targetType: params.targetType,
      targetName: params.targetName,
      repoUrl: params.repoUrl,
      branch: params.branch || "main",
      entrypoint: params.entrypoint || "index.ts",
      webhookSecretHash: crypto.createHash("sha256").update(params.webhookSecret).digest("hex"),
      createdAt: new Date().toISOString(),
    };
    this.repos.push(rec);
    this.save();
    return rec;
  }

  listRepos(projectId?: string): GitRepoConfig[] {
    return this.repos.filter((r) => !projectId || r.projectId === projectId);
  }

  listJobs(projectId?: string): BuildJob[] {
    return this.jobs.filter((j) => !projectId || j.projectId === projectId).slice().reverse();
  }

  verifyWebhook(rawBody: string, signatureHeader: string, secret: string, deliveryId?: string): { ok: boolean; error?: string } {
    if (!verifyGitWebhookSignature(rawBody, signatureHeader, secret)) {
      return { ok: false, error: "Invalid webhook signature" };
    }
    if (deliveryId) {
      const now = Date.now();
      for (const [k, ts] of this.seenDeliveries.entries()) {
        if (now - ts > 15 * 60_000) this.seenDeliveries.delete(k);
      }
      if (this.seenDeliveries.has(deliveryId)) {
        return { ok: false, error: "Duplicate webhook delivery (replay rejected)" };
      }
      this.seenDeliveries.set(deliveryId, now);
    }
    return { ok: true };
  }

  /**
   * Executes an isolated disposable git checkout + artifact build without mutating server repo.
   */
  async runBuild(
    repo: GitRepoConfig,
    deployments: DeploymentStore,
    options?: { environment?: "preview" | "production"; timeoutMs?: number; deliveryId?: string; creator?: string },
  ): Promise<{ job: BuildJob; deployment?: DeploymentRecord }> {
    const job: BuildJob = {
      id: crypto.randomUUID(),
      projectId: repo.projectId,
      targetType: repo.targetType,
      targetName: repo.targetName,
      repoUrl: repo.repoUrl,
      branch: repo.branch,
      deliveryId: options?.deliveryId,
      status: "building",
      logs: [],
      createdAt: new Date().toISOString(),
    };
    this.jobs.push(job);
    this.save();

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-build-"));
    const timeoutMs = options?.timeoutMs ?? 30_000;
    try {
      const cloneOut = await runGit(["clone", "--depth", "1", "--branch", repo.branch, "--", repo.repoUrl, tmpDir], timeoutMs);
      job.logs.push(redactSecrets(cloneOut || "Cloned repository"));
      const sha = (await runGit(["-C", tmpDir, "rev-parse", "HEAD"], 5000)).trim();
      job.commitSha = sha;

      const entryPath = path.resolve(tmpDir, repo.entrypoint);
      if (!entryPath.startsWith(tmpDir + path.sep) || !fs.existsSync(entryPath)) {
        throw new Error(`Entrypoint not found: ${repo.entrypoint}`);
      }
      const content = fs.readFileSync(entryPath, "utf8");
      if (!content.trim()) throw new Error("Entrypoint file is empty");

      const deployment = deployments.create({
        projectId: repo.projectId,
        targetType: repo.targetType,
        targetName: repo.targetName,
        content,
        environment: options?.environment || "preview",
        sourceCommit: sha,
        creator: options?.creator || "git-webhook",
      });
      job.deploymentId = deployment.id;
      job.status = "ready";
      job.finishedAt = new Date().toISOString();
      this.save();
      return { job, deployment };
    } catch (err) {
      job.status = "failed";
      job.error = redactSecrets(err instanceof Error ? err.message : String(err));
      job.logs.push(`ERROR: ${job.error}`);
      job.finishedAt = new Date().toISOString();
      this.save();
      return { job };
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
}

function runGit(args: string[], timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn("git", args, { stdio: ["ignore", "pipe", "pipe"], env: { PATH: process.env.PATH || "/usr/bin:/bin", GIT_TERMINAL_PROMPT: "0" } });
    let out = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error("Git build step timed out"));
    }, timeoutMs);
    child.stdout.on("data", (d) => { out += d.toString(); });
    child.stderr.on("data", (d) => { out += d.toString(); });
    child.on("error", (e) => { clearTimeout(timer); reject(e); });
    child.on("close", (code) => {
      clearTimeout(timer);
      if (code === 0) resolve(out);
      else reject(new Error(`git exited with code ${code}: ${out.slice(0, 400)}`));
    });
  });
}
