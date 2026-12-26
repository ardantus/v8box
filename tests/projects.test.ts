import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ProjectStore } from "../core/projects.ts";

test("M02: project CRUD persists across restarts and enforces resource ownership", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-proj-"));
  const filePath = path.join(tmpDir, "projects.json");

  const store1 = new ProjectStore(filePath);
  const p1 = store1.create({ name: "Homelab Core", description: "Primary services" });
  const p2 = store1.create({ name: "Staging App", slug: "staging-app" });

  assert.equal(p1.slug, "homelab-core");
  assert.equal(store1.list().length, 2);

  // Assign resource & prevent cross-project hijack
  store1.assignResource(p1.id, "workers", "hello.ts");
  assert.equal(store1.assertResourceAccess(p1.id, "workers", "hello.ts"), true);
  assert.equal(store1.assertResourceAccess(p2.id, "workers", "hello.ts"), false);

  assert.throws(() => {
    store1.assignResource(p2.id, "workers", "hello.ts");
  }, /already assigned/);

  // Legacy migration helper
  store1.migrateLegacyResources(p1.id, { pages: ["demo"], databases: ["crm"] });
  assert.equal(store1.assertResourceAccess(p1.id, "pages", "demo"), true);
  assert.equal(store1.assertResourceAccess(p1.id, "databases", "crm"), true);

  // Persistence across restart
  const store2 = new ProjectStore(filePath);
  const reloaded = store2.get(p1.id);
  assert.ok(reloaded);
  assert.deepEqual(reloaded.resources.workers, ["hello.ts"]);
  assert.deepEqual(reloaded.resources.pages, ["demo"]);

  // Update & delete
  store2.update(p2.id, { description: "Updated staging", status: "suspended" });
  assert.equal(store2.get(p2.id)?.status, "suspended");
  assert.equal(store2.delete(p2.id), true);
  assert.equal(store2.list().length, 1);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
