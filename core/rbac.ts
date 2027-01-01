export type RbacRole = "owner" | "admin" | "developer" | "viewer";

export type RbacPermission =
  | "projects:read"
  | "projects:write"
  | "workers:read"
  | "workers:write"
  | "deployments:write"
  | "secrets:write"
  | "security:write"
  | "backups:write"
  | "users:write"
  | "audit:read";

export interface RbacPrincipal {
  userId: string;
  role: RbacRole;
  active: boolean;
  projectIds: string[]; // "*" for global owner/admin
}

const ROLE_PERMISSIONS: Record<RbacRole, ReadonlySet<RbacPermission>> = {
  owner: new Set([
    "projects:read", "projects:write", "workers:read", "workers:write",
    "deployments:write", "secrets:write", "security:write", "backups:write",
    "users:write", "audit:read",
  ]),
  admin: new Set([
    "projects:read", "projects:write", "workers:read", "workers:write",
    "deployments:write", "secrets:write", "security:write", "backups:write",
    "audit:read",
  ]),
  developer: new Set([
    "projects:read", "workers:read", "workers:write", "deployments:write", "secrets:write",
  ]),
  viewer: new Set([
    "projects:read", "workers:read",
  ]),
};

/**
 * M09: Role-Based Access Control with project membership isolation and active-state enforcement.
 */
export function canPerform(
  principal: RbacPrincipal,
  permission: RbacPermission,
  projectId?: string,
): { allowed: boolean; reason?: string } {
  if (!principal.active) {
    return { allowed: false, reason: "Account is inactive or revoked" };
  }
  const perms = ROLE_PERMISSIONS[principal.role];
  if (!perms || !perms.has(permission)) {
    return { allowed: false, reason: `Role ${principal.role} lacks permission ${permission}` };
  }
  if (projectId && principal.role !== "owner" && !principal.projectIds.includes("*")) {
    if (!principal.projectIds.includes(projectId)) {
      return { allowed: false, reason: `Cross-project access denied for project ${projectId}` };
    }
  }
  return { allowed: true };
}

/**
 * Ensures at least one active owner always remains (owner recovery protection).
 */
export function canModifyUserRoleOrStatus(
  allUsers: Array<{ id: string; role: RbacRole; active: boolean }>,
  targetUserId: string,
  nextRole: RbacRole,
  nextActive: boolean,
): { allowed: boolean; reason?: string } {
  const activeOwnersAfter = allUsers.filter((u) => {
    const role = u.id === targetUserId ? nextRole : u.role;
    const active = u.id === targetUserId ? nextActive : u.active;
    return role === "owner" && active;
  });
  if (activeOwnersAfter.length === 0) {
    return { allowed: false, reason: "Cannot demote or disable the last active owner" };
  }
  return { allowed: true };
}
