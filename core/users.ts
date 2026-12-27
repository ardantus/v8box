import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { hashPassword, verifyPassword } from "./security.ts";

export type UserRole = "owner" | "admin" | "developer" | "viewer";

export interface UserRecord {
  id: string;
  username: string;
  passwordHash: string;
  role: UserRole;
  workspaceId: string;
  active: boolean;
  createdAt: string;
}

export type SafeUserRecord = Omit<UserRecord, "passwordHash">;

const ROLE_WEIGHT: Record<UserRole, number> = {
  viewer: 1,
  developer: 2,
  admin: 3,
  owner: 4,
};

/**
 * M19: Multi-user authentication (username + scrypt password) & RBAC / Workspace isolation.
 */
export class UserStore {
  private users = new Map<string, UserRecord>();
  private filePath: string;

  constructor(filePath = "./storage/users.json", defaultAdminPassword?: string) {
    this.filePath = filePath;
    this.load();
    if (this.users.size === 0 && defaultAdminPassword) {
      this.create({
        username: "admin",
        password: defaultAdminPassword,
        role: "owner",
        workspaceId: "default",
      });
    }
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as UserRecord[];
      for (const u of raw) if (u?.id) this.users.set(u.id, u);
    } catch { /* ignore */ }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.users.values()), null, 2), "utf8");
  }

  findByUsername(username: string): UserRecord | null {
    const clean = username.trim().toLowerCase();
    for (const u of this.users.values()) {
      if (u.username.toLowerCase() === clean) return u;
    }
    return null;
  }

  create(input: { username: string; password: string; role?: UserRole; workspaceId?: string }): SafeUserRecord {
    const username = input.username.trim().toLowerCase();
    if (!/^[a-z0-9._-]{2,32}$/.test(username)) {
      throw new Error("Username must be 2-32 chars (a-z, 0-9, ., _, -)");
    }
    if (!input.password || input.password.length < 4) {
      throw new Error("Password must be at least 4 characters");
    }
    if (this.findByUsername(username)) {
      throw new Error(`User '${username}' already exists`);
    }

    const rec: UserRecord = {
      id: crypto.randomUUID(),
      username,
      passwordHash: input.password.startsWith("scrypt$") ? input.password : hashPassword(input.password),
      role: input.role || "developer",
      workspaceId: (input.workspaceId || "default").trim(),
      active: true,
      createdAt: new Date().toISOString(),
    };
    this.users.set(rec.id, rec);
    this.save();
    const { passwordHash: _hidden, ...safe } = rec;
    return safe;
  }

  authenticate(username: string, password: string): SafeUserRecord | null {
    const user = this.findByUsername(username || "admin");
    if (!user || !user.active) return null;
    if (!verifyPassword(password, user.passwordHash)) return null;
    const { passwordHash: _hidden, ...safe } = user;
    return safe;
  }

  hasRole(userRole: UserRole, requiredRole: UserRole): boolean {
    return ROLE_WEIGHT[userRole] >= ROLE_WEIGHT[requiredRole];
  }

  canAccessWorkspace(user: SafeUserRecord, workspaceId: string): boolean {
    if (user.role === "owner") return true;
    return user.workspaceId === workspaceId;
  }

  updateRole(id: string, role: UserRole): SafeUserRecord {
    const u = this.users.get(id);
    if (!u) throw new Error("User not found");
    u.role = role;
    this.save();
    const { passwordHash: _hidden, ...safe } = u;
    return safe;
  }

  delete(id: string): boolean {
    const u = this.users.get(id);
    if (!u || u.username === "admin") return false;
    const ok = this.users.delete(id);
    if (ok) this.save();
    return ok;
  }

  list(): SafeUserRecord[] {
    return Array.from(this.users.values()).map(({ passwordHash: _hidden, ...safe }) => safe);
  }
}
