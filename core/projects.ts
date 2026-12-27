import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type ResourceKind =
  | "workers"
  | "pages"
  | "databases"
  | "buckets"
  | "kvNamespaces"
  | "queues"
  | "durableObjects"
  | "domains";

export interface ProjectResources {
  workers: string[];
  pages: string[];
  databases: string[];
  buckets: string[];
  kvNamespaces: string[];
  queues: string[];
  durableObjects: string[];
  domains: string[];
}

export interface ProjectQuotas {
  maxWorkers: number;
  maxPages: number;
  maxDatabases: number;
  maxBuckets: number;
}

export interface ProjectRecord {
  id: string;
  name: string;
  slug: string;
  description: string;
  status: "active" | "suspended" | "archived";
  owner: string;
  createdAt: string;
  updatedAt: string;
  resources: ProjectResources;
  envVars: Record<string, string>;
  secretKeys: string[];
  quotas: ProjectQuotas;
}

const DEFAULT_QUOTAS: ProjectQuotas = {
  maxWorkers: 25,
  maxPages: 10,
  maxDatabases: 10,
  maxBuckets: 10,
};

function emptyResources(): ProjectResources {
  return {
    workers: [],
    pages: [],
    databases: [],
    buckets: [],
    kvNamespaces: [],
    queues: [],
    durableObjects: [],
    domains: [],
  };
}

export function isValidSlug(slug: string): boolean {
  return /^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$/.test(slug);
}

export class ProjectStore {
  private projects = new Map<string, ProjectRecord>();
  private filePath: string;

  constructor(filePath = "./storage/projects.json") {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as ProjectRecord[];
      for (const p of raw) {
        if (p && p.id) this.projects.set(p.id, {...p,resources:{...emptyResources(),...p.resources}});
      }
    } catch {
      // Preserve empty map if unreadable
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    const tmp = `${this.filePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(Array.from(this.projects.values()), null, 2), "utf8");
    fs.renameSync(tmp, this.filePath);
  }

  list(): ProjectRecord[] {
    return Array.from(this.projects.values()).sort((a, b) => a.name.localeCompare(b.name));
  }

  get(id: string): ProjectRecord | null {
    return this.projects.get(id) || null;
  }

  getBySlug(slug: string): ProjectRecord | null {
    for (const p of this.projects.values()) {
      if (p.slug === slug) return p;
    }
    return null;
  }

  create(input: { name: string; slug?: string; description?: string; owner?: string }): ProjectRecord {
    const name = input.name.trim();
    if (!name) throw new Error("Project name is required");

    const slug = (input.slug || name)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");

    if (!isValidSlug(slug)) {
      throw new Error(`Invalid project slug: ${slug}`);
    }
    if (this.getBySlug(slug)) {
      throw new Error(`Project with slug '${slug}' already exists`);
    }

    const now = new Date().toISOString();
    const record: ProjectRecord = {
      id: crypto.randomUUID(),
      name,
      slug,
      description: (input.description || "").trim(),
      status: "active",
      owner: input.owner || "admin",
      createdAt: now,
      updatedAt: now,
      resources: emptyResources(),
      envVars: {},
      secretKeys: [],
      quotas: { ...DEFAULT_QUOTAS },
    };

    this.projects.set(record.id, record);
    this.save();
    return record;
  }

  update(
    id: string,
    patch: Partial<Pick<ProjectRecord, "name" | "description" | "status" | "envVars" | "quotas">>,
  ): ProjectRecord {
    const existing = this.projects.get(id);
    if (!existing) throw new Error("Project not found");

    if (patch.name !== undefined) {
      const trimmed = patch.name.trim();
      if (!trimmed) throw new Error("Project name cannot be empty");
      existing.name = trimmed;
    }
    if (patch.description !== undefined) existing.description = patch.description.trim();
    if (patch.status !== undefined) existing.status = patch.status;
    if (patch.envVars !== undefined) existing.envVars = { ...patch.envVars };
    if (patch.quotas !== undefined) existing.quotas = { ...existing.quotas, ...patch.quotas };

    existing.updatedAt = new Date().toISOString();
    this.save();
    return existing;
  }

  delete(id: string): boolean {
    const deleted = this.projects.delete(id);
    if (deleted) this.save();
    return deleted;
  }

  assignResource(projectId: string, kind: ResourceKind, resourceName: string): ProjectRecord {
    const project = this.projects.get(projectId);
    if (!project) throw new Error("Project not found");

    // Enforce single-project ownership
    for (const other of this.projects.values()) {
      if (other.id !== projectId && other.resources[kind].includes(resourceName)) {
        throw new Error(`Resource '${resourceName}' is already assigned to project '${other.slug}'`);
      }
    }

    if (!project.resources[kind].includes(resourceName)) {
      project.resources[kind].push(resourceName);
      project.updatedAt = new Date().toISOString();
      this.save();
    }
    return project;
  }

  unassignResource(projectId: string, kind: ResourceKind, resourceName: string): ProjectRecord {
    const project = this.projects.get(projectId);
    if (!project) throw new Error("Project not found");

    project.resources[kind] = project.resources[kind].filter((r) => r !== resourceName);
    project.updatedAt = new Date().toISOString();
    this.save();
    return project;
  }

  assertResourceAccess(projectId: string, kind: ResourceKind, resourceName: string): boolean {
    const project = this.projects.get(projectId);
    if (!project || project.status !== "active") return false;
    return project.resources[kind].includes(resourceName);
  }

  migrateLegacyResources(
    projectId: string,
    legacy: Partial<Record<ResourceKind, string[]>>,
  ): ProjectRecord {
    const project = this.projects.get(projectId);
    if (!project) throw new Error("Project not found");

    for (const [kind, items] of Object.entries(legacy) as [ResourceKind, string[] | undefined][]) {
      for (const item of items || []) {
        this.assignResource(projectId, kind, item);
      }
    }
    return project;
  }
}
