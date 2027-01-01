import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { DeploymentStore } from "../core/deployments.ts";
import { BuildPipeline } from "../core/build-runner.ts";

test("M02: Real Git fixture build, preview, promote, canary traffic split with affinity, active delete protection & rollback", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m02-"));
  try {
    // 1. Create a real local git repository fixture
    const repoDir = path.join(tmp, "fixture-repo");
    fs.mkdirSync(repoDir);
    execFileSync("git", ["init", "-b", "main"], { cwd: repoDir });
    execFileSync("git", ["config", "user.email", "ci@v8box.local"], { cwd: repoDir });
    execFileSync("git", ["config", "user.name", "V8Box CI"], { cwd: repoDir });
    fs.writeFileSync(path.join(repoDir, "index.ts"), 'export default { fetch() { return new Response("v1-git"); } }\n');
    execFileSync("git", ["add", "."], { cwd: repoDir });
    execFileSync("git", ["commit", "-m", "initial v1"], { cwd: repoDir });

    const deployments = new DeploymentStore(path.join(tmp, "deployments.json"), path.join(tmp, "artifacts"));
    const pipeline = new BuildPipeline(path.join(tmp, "repos.json"), path.join(tmp, "jobs.json"));

    const secret = "webhook-secret-m02";
    const repo = pipeline.registerRepo({
      projectId: "proj-1",
      targetType: "worker",
      targetName: "api.ts",
      repoUrl: repoDir,
      branch: "main",
      entrypoint: "index.ts",
      webhookSecret: secret,
    });

    // Verify webhook signature & replay protection
    const payload = JSON.stringify({ ref: "refs/heads/main" });
    const sig = "sha256=" + crypto.createHmac("sha256", secret).update(payload).digest("hex");
    assert.equal(pipeline.verifyWebhook(payload, sig, secret, "deliv-1").ok, true);
    assert.equal(pipeline.verifyWebhook(payload, sig, secret, "deliv-1").ok, false); // replay rejected
    assert.equal(pipeline.verifyWebhook(payload, "sha256=bad", secret, "deliv-2").ok, false);

    // Run isolated build for v1 (production)
    const build1 = await pipeline.runBuild(repo, deployments, { environment: "production", deliveryId: "deliv-1" });
    assert.equal(build1.job.status, "ready");
    assert.ok(build1.deployment);
    assert.ok(build1.job.commitSha && build1.job.commitSha.length >= 7);

    // Active production deployment cannot be deleted
    assert.throws(() => deployments.delete(build1.deployment!.id), /Cannot delete active production deployment/);

    // Invalid build (missing entrypoint) fails and leaves v1 active
    const badRepo = { ...repo, entrypoint: "does-not-exist.ts" };
    const failedBuild = await pipeline.runBuild(badRepo, deployments, { environment: "production" });
    assert.equal(failedBuild.job.status, "failed");
    assert.equal(deployments.getActive("proj-1", "api.ts")?.id, build1.deployment!.id);

    // Commit v2 and build as preview
    fs.writeFileSync(path.join(repoDir, "index.ts"), 'export default { fetch() { return new Response("v2-git"); } }\n');
    execFileSync("git", ["add", "."], { cwd: repoDir });
    execFileSync("git", ["commit", "-m", "v2"], { cwd: repoDir });
    const build2 = await pipeline.runBuild(repo, deployments, { environment: "preview" });
    assert.equal(build2.job.status, "ready");
    assert.ok(build2.deployment);

    // Configure 70/30 canary traffic split
    assert.throws(() => deployments.setTrafficSplit("proj-1", "api.ts", [
      { deploymentId: build1.deployment!.id, weight: 60 },
      { deploymentId: build2.deployment!.id, weight: 30 },
    ]), /summing to 100/);

    deployments.setTrafficSplit("proj-1", "api.ts", [
      { deploymentId: build1.deployment!.id, weight: 70 },
      { deploymentId: build2.deployment!.id, weight: 30 },
    ]);

    // Canary-referenced preview cannot be deleted
    assert.throws(() => deployments.delete(build2.deployment!.id), /canary traffic split/);

    // Deterministic affinity returns same deployment for same key
    const firstChoice = deployments.resolveDeployment("proj-1", "api.ts", "user-42")?.id;
    for (let i = 0; i < 10; i++) {
      assert.equal(deployments.resolveDeployment("proj-1", "api.ts", "user-42")?.id, firstChoice);
    }

    // Distribution across 200 distinct keys approximates 70/30
    let v1Count = 0;
    let v2Count = 0;
    for (let i = 0; i < 200; i++) {
      const picked = deployments.resolveDeployment("proj-1", "api.ts", `client-${i}`)?.id;
      if (picked === build1.deployment!.id) v1Count++;
      else if (picked === build2.deployment!.id) v2Count++;
    }
    assert.ok(v1Count > 100 && v2Count > 30, `Expected ~70/30 split, got ${v1Count}/${v2Count}`);

    // Rollback to v1 & clear split
    deployments.setTrafficSplit("proj-1", "api.ts", []);
    deployments.rollback(build1.deployment!.id);
    assert.equal(deployments.getActive("proj-1", "api.ts")?.id, build1.deployment!.id);
    // Inactive preview can now be deleted
    assert.equal(deployments.delete(build2.deployment!.id), true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
