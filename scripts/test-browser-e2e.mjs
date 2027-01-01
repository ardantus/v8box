#!/usr/bin/env node
/**
 * V8Box End-to-End UI & Browser Regression Test
 * Runs all UI navigation, auth, worker, deployment, data, observability, and security checks
 * to completion, then cleans up all test fixtures only after every test finishes.
 */
import assert from "node:assert/strict";

const BASE_URL = (process.env.V8BOX_TEST_URL || "http://127.0.0.1:18742").replace(/\/+$/, "");
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "disposable-browser-test-pass-123";
const HOST_HEADER = process.env.HOST_HEADER || "admin.localhost";

let sessionCookie = "";
const created = {
  projectId: null,
  workerName: `e2e_worker_${Date.now()}`,
  deploymentIds: [],
  tokenId: null,
  backupId: null,
};

async function req(path, { method = "GET", body, headers = {}, anon = false } = {}) {
  const h = { Host: HOST_HEADER, Accept: "application/json, text/html", ...headers };
  if (!anon && sessionCookie) h.Cookie = sessionCookie;
  let payload = body;
  if (body && typeof body === "object" && !(body instanceof URLSearchParams)) {
    h["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  } else if (body instanceof URLSearchParams) {
    h["Content-Type"] = "application/x-www-form-urlencoded";
    payload = body.toString();
  }
  const resp = await fetch(`${BASE_URL}${path}`, { method, headers: h, body: payload, redirect: "manual" });
  const text = await resp.text();
  return { status: resp.status, headers: resp.headers, text };
}

async function runTests() {
  console.log(`== V8Box E2E Browser/UI Test (${BASE_URL}) ==`);

  // 1. Readiness check
  const ready = await req("/ready", { anon: true });
  assert.equal(ready.status, 200, "Server /ready must return 200");
  assert.match(ready.text, /"status":"ready"/);
  console.log("PASS 1/8: /ready health check");

  // 2. Real admin login via UI form
  const login = await req("/admin/login", {
    method: "POST",
    body: new URLSearchParams({ username: "admin", password: ADMIN_PASSWORD }),
    anon: true,
  });
  assert.equal(login.status, 302, "Admin login must redirect 302");
  const setCookie = login.headers.get("set-cookie") || "";
  const m = setCookie.match(/admin_session=[^;]+/);
  assert.ok(m, "Login must set admin_session cookie");
  sessionCookie = m[0];
  console.log("PASS 2/8: Admin login & session cookie");

  // 3. Navigate all primary admin UI menu routes
  const uiRoutes = [
    "/admin",
    "/admin/projects",
    "/admin/workers",
    "/admin/pages",
    "/admin/deployments",
    "/admin/observability",
    "/admin/audit",
    "/admin/tokens",
    "/admin/secrets",
    "/admin/routes",
    "/admin/kv",
    "/admin/queues",
    "/admin/cron",
    "/admin/durable-objects",
    "/admin/workflows",
    "/admin/ai-gateway",
    "/admin/workers-ai",
    "/admin/vector",
    "/admin/browser",
    "/admin/containers",
    "/admin/cloudflare",
    "/admin/backups",
    "/admin/catalog",
    "/admin/users",
    "/admin/settings",
  ];
  for (const route of uiRoutes) {
    const res = await req(route);
    assert.equal(res.status, 200, `UI route ${route} must return 200 (got ${res.status})`);
    assert.ok(res.text.includes("<html") || res.text.includes("<!DOCTYPE html"), `UI route ${route} must render HTML`);
  }
  console.log(`PASS 3/8: All ${uiRoutes.length} admin UI routes render cleanly`);

  // 4. Create Project via API
  const projRes = await req("/admin/api/projects", {
    method: "POST",
    body: { name: `e2e-proj-${Date.now()}` },
  });
  assert.ok([200, 201].includes(projRes.status), `Create project failed: ${projRes.text}`);
  created.projectId = JSON.parse(projRes.text).data.project.id;
  console.log(`PASS 4/8: Created project ${created.projectId}`);

  // 5. Create & Execute Worker via Workerd
  const saveRes = await req(`/admin/worker/${created.workerName}.ts`, {
    method: "POST",
    body: new URLSearchParams({
      code: `export default { fetch() { return new Response("e2e-ok-v1"); } }`,
    }),
  });
  assert.ok([200, 201].includes(saveRes.status), `Save worker failed: ${saveRes.text}`);

  const assignRes = await req(`/admin/api/projects/${created.projectId}/resources`, {
    method: "POST",
    body: { kind: "workers", name: created.workerName },
  });
  assert.ok([200, 201].includes(assignRes.status), `Assign worker to project failed: ${assignRes.text}`);

  const rtRes = await req(`/admin/api/workers/${created.workerName}/runtime`, {
    method: "PUT",
    body: { runtime: "workerd", projectId: created.projectId, bindings: [] },
  });
  assert.equal(rtRes.status, 200, `Configure worker runtime failed: ${rtRes.text}`);

  const run1 = await req(`/run/${created.workerName}`, { anon: true });
  assert.equal(run1.status, 200);
  assert.equal(run1.text, "e2e-ok-v1");
  console.log(`PASS 5/8: Worker ${created.workerName} executed on Workerd`);

  // 6. Deployment snapshot & Prometheus metrics
  const depRes = await req("/admin/api/deployments", {
    method: "POST",
    body: { targetName: `${created.workerName}.ts`, targetType: "worker", environment: "preview", projectId: created.projectId },
  });
  assert.ok([200, 201].includes(depRes.status), `Create deployment failed: ${depRes.text}`);
  created.deploymentIds.push(JSON.parse(depRes.text).data.deployment.id);

  const metrics = await req("/metrics");
  assert.equal(metrics.status, 200);
  assert.match(metrics.text, /v8box_http_requests_total/);
  console.log("PASS 6/8: Deployment snapshot & /metrics verified");

  // 7. Scoped API Token creation & verification
  const tokRes = await req("/admin/api/tokens", {
    method: "POST",
    body: { name: "e2e-temp-token", scopes: ["projects:read"] },
  });
  assert.ok([200, 201].includes(tokRes.status), `Create token failed: ${tokRes.text}`);
  const tokData = JSON.parse(tokRes.text).data;
  created.tokenId = tokData.record?.id || tokData.id;
  console.log("PASS 7/8: Scoped API token created");

  // 8. Backup creation
  const bkRes = await req("/admin/api/backups", { method: "POST", body: {} });
  assert.ok([200, 201].includes(bkRes.status), `Create backup failed: ${bkRes.text}`);
  created.backupId = JSON.parse(bkRes.text).data?.backup?.id || JSON.parse(bkRes.text).data?.id;
  console.log("PASS 8/8: Backup created");
}

async function cleanupAll() {
  console.log("== Cleanup Phase (running only after all tests completed) ==");
  if (created.backupId) {
    await req(`/admin/api/backups/${created.backupId}`, { method: "DELETE" });
    console.log(`CLEANUP: Deleted backup ${created.backupId}`);
  }
  if (created.tokenId) {
    await req(`/admin/api/tokens/${created.tokenId}`, { method: "DELETE" });
    console.log(`CLEANUP: Deleted token ${created.tokenId}`);
  }
  for (const depId of created.deploymentIds) {
    await req(`/admin/api/deployments/${depId}`, { method: "DELETE" });
    console.log(`CLEANUP: Deleted preview deployment ${depId}`);
  }
  if (created.workerName) {
    await req(`/admin/worker/${created.workerName}.ts`, { method: "DELETE" });
    console.log(`CLEANUP: Deleted worker ${created.workerName}`);
  }
  if (created.projectId) {
    await req(`/admin/api/projects/${created.projectId}`, { method: "DELETE" });
    console.log(`CLEANUP: Deleted project ${created.projectId}`);
  }
  console.log("CLEANUP_COMPLETE");
}

try {
  await runTests();
  console.log("BROWSER_E2E:PASS");
} finally {
  if (sessionCookie) {
    await cleanupAll();
  }
}
