import test from "node:test";
import assert from "node:assert/strict";
import { canPerform, canModifyUserRoleOrStatus, type RbacPrincipal } from "../core/rbac.ts";

test("M09: RBAC denial matrix enforces role scopes, cross-project isolation, inactive accounts, and last-owner protection", () => {
  const owner: RbacPrincipal = { userId: "u1", role: "owner", active: true, projectIds: ["*"] };
  const dev: RbacPrincipal = { userId: "u2", role: "developer", active: true, projectIds: ["proj-a"] };
  const viewer: RbacPrincipal = { userId: "u3", role: "viewer", active: true, projectIds: ["proj-a"] };
  const disabledDev: RbacPrincipal = { userId: "u4", role: "developer", active: false, projectIds: ["proj-a"] };

  // Owner can manage users and any project
  assert.equal(canPerform(owner, "users:write").allowed, true);
  assert.equal(canPerform(owner, "deployments:write", "proj-b").allowed, true);

  // Developer can deploy in own project, denied in other project, denied security/users/backups
  assert.equal(canPerform(dev, "deployments:write", "proj-a").allowed, true);
  assert.equal(canPerform(dev, "deployments:write", "proj-b").allowed, false);
  assert.equal(canPerform(dev, "projects:read", "proj-b").allowed, false);
  assert.equal(canPerform(dev, "users:write").allowed, false);
  assert.equal(canPerform(dev, "backups:write").allowed, false);

  // Viewer is read-only in own project
  assert.equal(canPerform(viewer, "workers:read", "proj-a").allowed, true);
  assert.equal(canPerform(viewer, "workers:write", "proj-a").allowed, false);
  assert.equal(canPerform(viewer, "workers:read", "proj-b").allowed, false);

  // Inactive account denied everything
  assert.equal(canPerform(disabledDev, "projects:read", "proj-a").allowed, false);

  // Last-owner recovery protection
  const users = [{ id: "u1", role: "owner" as const, active: true }, { id: "u2", role: "developer" as const, active: true }];
  assert.equal(canModifyUserRoleOrStatus(users, "u1", "admin", true).allowed, false);
  assert.equal(canModifyUserRoleOrStatus(users, "u1", "owner", false).allowed, false);
  assert.equal(canModifyUserRoleOrStatus(users, "u2", "viewer", false).allowed, true);
});
