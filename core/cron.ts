import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface CronScheduleRecord {
  id: string;
  workerName: string;
  expression: string;
  enabled: boolean;
  running: boolean;
  lastRunAt?: string;
  lastStatus?: "success" | "error";
  createdAt: string;
}

function matchField(field: string, value: number, min: number, max: number): boolean {
  if (field === "*") return true;
  for (const part of field.split(",")) {
    if (part.startsWith("*/")) {
      const step = Number(part.slice(2));
      if (Number.isInteger(step) && step > 0 && (value - min) % step === 0) return true;
    } else if (part.includes("-")) {
      const [a, b] = part.split("-").map(Number);
      if (Number.isInteger(a) && Number.isInteger(b) && value >= a && value <= b) return true;
    } else {
      const num = Number(part);
      if (Number.isInteger(num) && num >= min && num <= max && value === num) return true;
    }
  }
  return false;
}

export function isValidCronExpression(expr: string): boolean {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) return false;
  return parts.every((p) => /^(\*|\*\/\d+|\d+(-\d+)?(,\d+(-\d+)?)*)$/.test(p));
}

export function matchesCronUtc(expr: string, date: Date): boolean {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) return false;
  const [min, hour, dom, month, dow] = parts;
  return (
    matchField(min, date.getUTCMinutes(), 0, 59) &&
    matchField(hour, date.getUTCHours(), 0, 23) &&
    matchField(dom, date.getUTCDate(), 1, 31) &&
    matchField(month, date.getUTCMonth() + 1, 1, 12) &&
    matchField(dow, date.getUTCDay(), 0, 6)
  );
}

export class CronRegistry {
  private schedules = new Map<string, CronScheduleRecord>();
  private filePath: string;

  constructor(filePath = "./storage/crons.json") {
    this.filePath = filePath;
    this.load();
  }

  private load(): void {
    if (!fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, "utf8")) as CronScheduleRecord[];
      for (const s of raw) {
        if (s && s.id) this.schedules.set(s.id, { ...s, running: false });
      }
    } catch {
      // Ignore corrupt file
    }
  }

  private save(): void {
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    fs.writeFileSync(this.filePath, JSON.stringify(Array.from(this.schedules.values()), null, 2), "utf8");
  }

  create(workerName: string, expression: string): CronScheduleRecord {
    if (!isValidCronExpression(expression)) {
      throw new Error(`Invalid cron expression: ${expression}`);
    }
    const rec: CronScheduleRecord = {
      id: crypto.randomUUID(),
      workerName,
      expression: expression.trim(),
      enabled: true,
      running: false,
      createdAt: new Date().toISOString(),
    };
    this.schedules.set(rec.id, rec);
    this.save();
    return rec;
  }

  list(): CronScheduleRecord[] {
    return Array.from(this.schedules.values());
  }

  getDueSchedules(now = new Date()): CronScheduleRecord[] {
    return this.list().filter((s) => s.enabled && !s.running && matchesCronUtc(s.expression, now));
  }

  markResult(id: string, status: "success" | "error"): void {
    const rec = this.schedules.get(id);
    if (!rec) return;
    rec.running = false;
    rec.lastRunAt = new Date().toISOString();
    rec.lastStatus = status;
    this.save();
  }

  update(id: string, patch: { expression?: string; enabled?: boolean }): CronScheduleRecord {
    const rec = this.schedules.get(id);
    if (!rec) throw new Error("Schedule not found");
    if (patch.expression !== undefined) {
      if (!isValidCronExpression(patch.expression)) throw new Error(`Invalid cron expression: ${patch.expression}`);
      rec.expression = patch.expression.trim();
    }
    if (patch.enabled !== undefined) rec.enabled = Boolean(patch.enabled);
    this.save();
    return rec;
  }

  delete(id: string): boolean {
    const ok = this.schedules.delete(id);
    if (ok) this.save();
    return ok;
  }
}
