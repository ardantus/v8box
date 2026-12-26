import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface D1Result<T = Record<string, unknown>> {
  results: T[];
  success: boolean;
  meta: {
    duration: number;
    changes: number;
    last_row_id: number | bigint;
  };
}

export class D1PreparedStatement {
  private db: DatabaseSync;
  private sql: string;
  private boundParams: unknown[] = [];

  constructor(db: DatabaseSync, sql: string) {
    this.db = db;
    this.sql = sql;
  }

  bind(...values: unknown[]): D1PreparedStatement {
    this.boundParams = values;
    return this;
  }

  async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const start = Date.now();
    const stmt = this.db.prepare(this.sql);
    const rows = stmt.all(...(this.boundParams as never[])) as T[];
    return {
      results: rows,
      success: true,
      meta: { duration: Date.now() - start, changes: 0, last_row_id: 0 },
    };
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | unknown | null> {
    const stmt = this.db.prepare(this.sql);
    const row = stmt.get(...(this.boundParams as never[])) as Record<string, unknown> | undefined;
    if (!row) return null;
    if (colName) return row[colName] ?? null;
    return row as T;
  }

  async run(): Promise<D1Result> {
    const start = Date.now();
    const stmt = this.db.prepare(this.sql);
    const info = stmt.run(...(this.boundParams as never[]));
    return {
      results: [],
      success: true,
      meta: {
        duration: Date.now() - start,
        changes: Number(info.changes || 0),
        last_row_id: info.lastInsertRowid ?? 0,
      },
    };
  }
}

export class D1Database {
  readonly name: string;
  readonly filePath: string;
  private db: DatabaseSync;

  constructor(name: string, baseDir = "./storage/d1") {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(name)) {
      throw new Error(`Invalid D1 database name: ${name}`);
    }
    this.name = name;
    fs.mkdirSync(baseDir, { recursive: true });
    this.filePath = path.join(baseDir, `${name}.sqlite`);
    this.db = new DatabaseSync(this.filePath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
  }

  prepare(sql: string): D1PreparedStatement {
    return new D1PreparedStatement(this.db, sql);
  }

  async batch<T = Record<string, unknown>>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
    const results: D1Result<T>[] = [];
    this.db.exec("BEGIN");
    try {
      for (const stmt of statements) {
        results.push(await stmt.all<T>());
      }
      this.db.exec("COMMIT");
      return results;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }

  async exec(sql: string): Promise<{ count: number; duration: number }> {
    const start = Date.now();
    this.db.exec(sql);
    return { count: 1, duration: Date.now() - start };
  }

  listTables(): string[] {
    const rows = this.db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
      .all() as { name: string }[];
    return rows.map((r) => r.name);
  }

  close(): void {
    this.db.close();
  }
}
