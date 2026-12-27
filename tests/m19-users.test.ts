import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { UserStore } from "../core/users.ts";

test("M19: UserStore bootstraps admin, authenticates username+password, enforces RBAC & workspace isolation", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m19-"));
  const file = path.join(tmpDir, "users.json");

  const store1 = new UserStore(file, "rootpassword");
  assert.ok(store1.authenticate("admin", "rootpassword"));
  assert.equal(store1.authenticate("admin", "wrong"), null);

  const dev = store1.create({ username: "budi", password: "budi-password", role: "developer", workspaceId: "ws-budi" });
  assert.equal(dev.username, "budi");
  assert.ok(store1.authenticate("budi", "budi-password"));
  assert.equal(store1.hasRole(dev.role, "developer"), true);
  assert.equal(store1.hasRole(dev.role, "admin"), false);
  assert.equal(store1.canAccessWorkspace(dev, "ws-budi"), true);
  assert.equal(store1.canAccessWorkspace(dev, "ws-other"), false);

  // Persist across restart & protect default admin from deletion
  const store2 = new UserStore(file, "rootpassword");
  assert.equal(store2.list().length, 2);
  const adminUser = store2.list().find((u) => u.username === "admin")!;
  assert.equal(store2.delete(adminUser.id), false);
  assert.equal(store2.delete(dev.id), true);
  assert.equal(store2.list().length, 1);

  fs.rmSync(tmpDir, { recursive: true, force: true });
});
