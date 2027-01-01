import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { redactSecrets } from "./security.ts";

export interface WorkflowRunRecord {
  id: string;
  projectId: string;
  workflowName: string;
  status: "running" | "completed" | "failed" | "cancelled";
  inputJson: string;
  outputJson?: string;
  error?: string;
  createdAt: string;
  updatedAt: string;
}

export interface WorkflowStepRecord {
  runId: string;
  stepName: string;
  status: "completed" | "failed";
  attempts: number;
  outputJson?: string;
  error?: string;
  completedAt: string;
}

export interface WorkflowStepContext {
  do<T>(stepName: string, fn: () => Promise<T> | T, options?: { retries?: number; backoffMs?: number }): Promise<T>;
  sleep(stepName: string, durationMs: number): Promise<void>;
}

/**
 * M07: Durable SQLite-Checkpointed Workflow Engine.
 * Persists each completed step; resuming after a crash never replays completed idempotent steps.
 */
export class DurableWorkflowEngine {
  private db: DatabaseSync;

  constructor(dbPath = "./storage/workflows.sqlite") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS workflow_runs (
        id TEXT PRIMARY KEY,
        project_id TEXT NOT NULL,
        workflow_name TEXT NOT NULL,
        status TEXT NOT NULL,
        input_json TEXT NOT NULL,
        output_json TEXT,
        error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS workflow_steps (
        run_id TEXT NOT NULL,
        step_name TEXT NOT NULL,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 1,
        output_json TEXT,
        error TEXT,
        completed_at TEXT NOT NULL,
        PRIMARY KEY (run_id, step_name)
      );
    `);
  }

  createRun(projectId: string, workflowName: string, input: unknown = {}): WorkflowRunRecord {
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const inputJson = JSON.stringify(input ?? {});
    this.db.prepare(`
      INSERT INTO workflow_runs (id, project_id, workflow_name, status, input_json, created_at, updated_at)
      VALUES (?, ?, ?, 'running', ?, ?, ?)
    `).run(id, projectId, workflowName, inputJson, now, now);
    return { id, projectId, workflowName, status: "running", inputJson, createdAt: now, updatedAt: now };
  }

  getRun(runId: string): WorkflowRunRecord | null {
    const r = this.db.prepare("SELECT * FROM workflow_runs WHERE id = ?").get(runId) as Record<string, unknown> | undefined;
    if (!r) return null;
    return {
      id: r.id as string,
      projectId: r.project_id as string,
      workflowName: r.workflow_name as string,
      status: r.status as WorkflowRunRecord["status"],
      inputJson: r.input_json as string,
      outputJson: (r.output_json as string) || undefined,
      error: (r.error as string) || undefined,
      createdAt: r.created_at as string,
      updatedAt: r.updated_at as string,
    };
  }

  listRuns(projectId?: string, limit = 100): WorkflowRunRecord[] {
    const rows = projectId
      ? this.db.prepare("SELECT * FROM workflow_runs WHERE project_id = ? ORDER BY created_at DESC LIMIT ?").all(projectId, limit) as Array<Record<string, unknown>>
      : this.db.prepare("SELECT * FROM workflow_runs ORDER BY created_at DESC LIMIT ?").all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: r.id as string,
      projectId: r.project_id as string,
      workflowName: r.workflow_name as string,
      status: r.status as WorkflowRunRecord["status"],
      inputJson: r.input_json as string,
      outputJson: (r.output_json as string) || undefined,
      error: (r.error as string) || undefined,
      createdAt: r.created_at as string,
      updatedAt: r.updated_at as string,
    }));
  }

  getSteps(runId: string): WorkflowStepRecord[] {
    const rows = this.db.prepare("SELECT * FROM workflow_steps WHERE run_id = ? ORDER BY completed_at ASC").all(runId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      runId: r.run_id as string,
      stepName: r.step_name as string,
      status: r.status as "completed" | "failed",
      attempts: Number(r.attempts),
      outputJson: (r.output_json as string) || undefined,
      error: (r.error as string) || undefined,
      completedAt: r.completed_at as string,
    }));
  }

  cancel(runId: string): boolean {
    const res = this.db.prepare("UPDATE workflow_runs SET status = 'cancelled', updated_at = ? WHERE id = ? AND status = 'running'").run(new Date().toISOString(), runId);
    return Number(res.changes) > 0;
  }

  async executeRun<T>(runId: string, handler: (step: WorkflowStepContext, input: unknown) => Promise<T>): Promise<WorkflowRunRecord> {
    const run = this.getRun(runId);
    if (!run) throw new Error("Workflow run not found");
    if (run.status === "cancelled") return run;

    const ctx: WorkflowStepContext = {
      do: async <R>(stepName: string, fn: () => Promise<R> | R, options?: { retries?: number; backoffMs?: number }): Promise<R> => {
        const currentRun = this.getRun(runId);
        if (currentRun?.status === "cancelled") throw new Error("Workflow cancelled");

        // Check durable checkpoint first — never replay completed idempotent steps
        const existing = this.db.prepare(
          "SELECT status, output_json FROM workflow_steps WHERE run_id = ? AND step_name = ? AND status = 'completed'",
        ).get(runId, stepName) as { status: string; output_json: string } | undefined;
        if (existing) {
          return JSON.parse(existing.output_json) as R;
        }

        const maxAttempts = Math.max(1, (options?.retries ?? 0) + 1);
        let lastErr: unknown;
        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
          try {
            const result = await fn();
            const serialized = redactSecrets(JSON.stringify(result ?? null).slice(0, 65536));
            this.db.prepare(`
              INSERT OR REPLACE INTO workflow_steps (run_id, step_name, status, attempts, output_json, error, completed_at)
              VALUES (?, ?, 'completed', ?, ?, NULL, ?)
            `).run(runId, stepName, attempt, serialized, new Date().toISOString());
            return result;
          } catch (err) {
            lastErr = err;
            if (attempt < maxAttempts && (options?.backoffMs ?? 0) > 0) {
              await new Promise((r) => setTimeout(r, options!.backoffMs));
            }
          }
        }
        const errMsg = redactSecrets(lastErr instanceof Error ? lastErr.message : String(lastErr));
        this.db.prepare(`
          INSERT OR REPLACE INTO workflow_steps (run_id, step_name, status, attempts, output_json, error, completed_at)
          VALUES (?, ?, 'failed', ?, NULL, ?, ?)
        `).run(runId, stepName, maxAttempts, errMsg, new Date().toISOString());
        throw lastErr;
      },
      sleep: async (stepName: string, durationMs: number): Promise<void> => {
        await ctx.do(stepName, async () => {
          await new Promise((r) => setTimeout(r, Math.min(durationMs, 300_000)));
          return { sleptMs: durationMs };
        });
      },
    };

    try {
      const output = await handler(ctx, JSON.parse(run.inputJson));
      const outJson = redactSecrets(JSON.stringify(output ?? null).slice(0, 65536));
      this.db.prepare("UPDATE workflow_runs SET status = 'completed', output_json = ?, error = NULL, updated_at = ? WHERE id = ?")
        .run(outJson, new Date().toISOString(), runId);
    } catch (err) {
      const current = this.getRun(runId);
      if (current?.status !== "cancelled") {
        const msg = redactSecrets(err instanceof Error ? err.message : String(err));
        this.db.prepare("UPDATE workflow_runs SET status = 'failed', error = ?, updated_at = ? WHERE id = ?")
          .run(msg, new Date().toISOString(), runId);
      }
    }
    return this.getRun(runId)!;
  }

  close(): void {
    try { this.db.close(); } catch { /* ignore */ }
  }
}
