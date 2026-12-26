import {
    Hono,
    getCookie,
    setCookie,
    deleteCookie,
    createClient,
    connect,
    S3Client,
    ListObjectsV2Command,
    ListBucketsCommand,
    DeleteObjectCommand,
    DeleteBucketCommand,
    CopyObjectCommand,
    CreateBucketCommand,
    PutObjectCommand,
    GetObjectCommand,
    JSZip,
    exists,
    join,
    extname,
    ensureDir,
} from "./deps.ts";
  import type { Context, Next } from "./deps.ts";
import type { ServiceContext, ApiResponse, ExecutionLog, PageProject, S3Object, S3Bucket } from "./types.ts";
import {
    renderLoginPage,
    renderDashboardOverviewPage,
    renderWorkersListPage,
    renderWorkerEditorPage,
    renderPagesManagerPage,
    renderDatabaseExplorerPage,
    renderS3BrowserPage,
} from "./ui/pages.ts";
import type { WorkerListItem } from "./ui/pages.ts";
import {
    renderServiceCatalogPage,
    renderCloudflareIntegrationPage,
} from "./ui/catalog.ts";
import {
    hashPassword,
    verifyPassword,
    SessionStore,
    LoginRateLimiter,
    ApiTokenStore,
    AuditLogger,
    validateZipEntries,
    verifyGitWebhookSignature,
} from "./core/security.ts";
import { ProjectStore } from "./core/projects.ts";
import type { ResourceKind } from "./core/projects.ts";
import { CronRegistry } from "./core/cron.ts";
import { SecretStore, RouteRegistry } from "./core/secrets.ts";
import { DeploymentStore } from "./core/deployments.ts";
import { TelemetryStore } from "./core/observability.ts";
import { BackupManager } from "./core/backup.ts";
import {
    WorkflowEngine,
    ContainerRegistry,
    VectorStore,
    AiGatewayRegistry,
    BrowserJobRegistry,
} from "./core/advanced.ts";
import type { AiProviderKind } from "./core/advanced.ts";
import { UserStore } from "./core/users.ts";
import type { UserRole } from "./core/users.ts";
import { CloudflareIntegrationManager } from "./core/cloudflare.ts";
import type { DeploymentMode } from "./core/cloudflare.ts";
import { WorkerdRuntimeManager } from "./core/runtime.ts";
import { KvJsonStore, DoJsonStore, QueueJsonStore } from "./core/storage-lite.ts";
import {
    renderProjectsPage,
    renderCronPage,
    renderKvPage,
    renderDurableObjectsPage,
    renderQueuesPage,
    renderRoutesPage,
    renderTokensPage,
    renderSecretsPage,
    renderAuditPage,
    renderObservabilityPage,
    renderDeploymentsPage,
    renderBackupsPage,
    renderWorkflowsPage,
    renderContainersPage,
    renderVectorPage,
    renderAiGatewayPage,
    renderWorkersAiPage,
    renderBrowserAutomationPage,
    renderUsersPage,
    renderSystemSettingsPage,
} from "./ui/platform-pages.ts";

// ============================================================================
// CONFIGURATION
// ============================================================================

const s3DefaultBucket = Deno.env.get("S3_DEFAULT_BUCKET") || Deno.env.get("S3_BUCKET") || "v8box";
const s3ProjectsBucket = Deno.env.get("S3_PROJECTS_BUCKET") || `${s3DefaultBucket}-projects`;
const s3FunctionsBucket = Deno.env.get("S3_FUNCTIONS_BUCKET") || `${s3DefaultBucket}-functions`;

const config = {
    adminPassword: Deno.env.get("ADMIN_PASSWORD") || "admin123",
    libsqlUrl: Deno.env.get("LIBSQL_URL") || "http://localhost:8080",
    libsqlAuthToken: Deno.env.get("LIBSQL_AUTH_TOKEN"),
    valkeyUrl: Deno.env.get("VALKEY_URL") || "redis://localhost:6379",
    s3Endpoint: Deno.env.get("S3_ENDPOINT") || "http://localhost:8333",
    s3AccessKey: Deno.env.get("S3_ACCESS_KEY") || "",
    s3SecretKey: Deno.env.get("S3_SECRET_KEY") || "",
  s3DefaultBucket,
  s3ProjectsBucket,
  s3FunctionsBucket,
    s3Region: Deno.env.get("S3_REGION") || "us-east-1",
    domain: Deno.env.get("DOMAIN") || "domain.tld",
    port: parseInt(Deno.env.get("PORT") || "8000"),
};

  const isLocalhostMode = config.domain === "localhost";

  function getWorkerBaseUrl(): string {
    if (isLocalhostMode) {
      return `http://localhost:${config.port}`;
    }
    return `http://api.${config.domain}:${config.port}`;
  }

  function getProjectBaseUrl(projectName: string): string {
    if (isLocalhostMode) {
      return `http://localhost:${config.port}/pages/${projectName}`;
    }
    return `http://${projectName}.${config.domain}:${config.port}`;
  }

// ============================================================================
// SERVICE INITIALIZATION
// ============================================================================

// LibSQL Client
const db = createClient({
    url: config.libsqlUrl,
    authToken: config.libsqlAuthToken,
});
const DATABASE_META_TABLE = "__v8box_databases";
const TABLE_META_TABLE = "__v8box_tables";

// Valkey (Redis) Client
const cache = await connect({
    hostname: new URL(config.valkeyUrl).hostname,
    port: parseInt(new URL(config.valkeyUrl).port || "6379"),
});

// S3 Client
const s3 = new S3Client({
    endpoint: config.s3Endpoint,
    region: config.s3Region,
    credentials: {
        accessKeyId: config.s3AccessKey,
        secretAccessKey: config.s3SecretKey,
    },
    forcePathStyle: true,
});

function getManagedBucketNames(): string[] {
    return [...new Set([
        config.s3DefaultBucket,
        config.s3ProjectsBucket,
        config.s3FunctionsBucket,
    ].filter(Boolean))];
}

async function bucketExists(bucketName: string): Promise<boolean> {
    try {
        await s3.send(new ListObjectsV2Command({ Bucket: bucketName, MaxKeys: 1 }));
        return true;
    } catch (error) {
        if (String(error).includes("NoSuchBucket")) {
            return false;
        }
        throw error;
    }
}

async function ensureS3Buckets(): Promise<void> {
    for (const bucketName of getManagedBucketNames()) {
        try {
            const exists = await bucketExists(bucketName);
            if (!exists) {
                await s3.send(new CreateBucketCommand({ Bucket: bucketName }));
                console.log(`✅ Created S3 bucket: ${bucketName}`);
            }
        } catch (error) {
            console.error(`⚠️ Failed to verify/create S3 bucket ${bucketName}:`, error);
        }
    }
}

await ensureS3Buckets();

async function ensureDatabaseMetadataTables(): Promise<void> {
  await db.execute(`
    CREATE TABLE IF NOT EXISTS ${DATABASE_META_TABLE} (
      name TEXT PRIMARY KEY,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )
  `);

  await db.execute(`
    CREATE TABLE IF NOT EXISTS ${TABLE_META_TABLE} (
      database_name TEXT NOT NULL,
      table_name TEXT NOT NULL,
      physical_name TEXT NOT NULL UNIQUE,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (database_name, table_name)
    )
  `);
}

await ensureDatabaseMetadataTables();

// Service Context for Workers
const services: ServiceContext = { db, cache, s3 };

// ============================================================================
// UTILITIES
// ============================================================================

// Validate filename/folder name (prevent path traversal)
function isValidName(name: string): boolean {
    return /^[a-zA-Z0-9_-]+$/.test(name);
}

// Get subdomain from hostname
function getSubdomain(hostname: string): string {
  const hostWithoutPort = hostname.split(":")[0];
  const parts = hostWithoutPort.split(".");

  if (parts.length === 2 && parts[1] === "localhost") {
    return parts[0] === "localhost" ? "" : parts[0];
  }

    if (parts.length > 2) {
        return parts[0];
    }
    return "";
}

// Log worker execution
async function logExecution(funcName: string, log: ExecutionLog): Promise<void> {
    try {
        await ensureDir("./logs");
        const logPath = `./logs/${funcName}.log`;
        const logLine = `[${log.timestamp}] ${log.status.toUpperCase()} - Duration: ${log.duration}ms${log.error ? ` - Error: ${log.error}` : ""}\n`;
        await Deno.writeTextFile(logPath, logLine, { append: true });
    } catch (error) {
        console.error("Failed to write log:", error);
    }
}

// Read last N lines from log file
async function readLastLogs(funcName: string, lines = 50): Promise<string[]> {
    try {
        const logPath = `./logs/${funcName}.log`;
        if (!await exists(logPath)) {
            return [];
        }
        const content = await Deno.readTextFile(logPath);
        const allLines = content.split("\n").filter(line => line.trim());
        return allLines.slice(-lines);
    } catch {
        return [];
    }
}

// Get MIME type from extension
function getMimeType(ext: string): string {
    const mimeTypes: Record<string, string> = {
        ".html": "text/html",
        ".css": "text/css",
        ".js": "application/javascript",
        ".json": "application/json",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".gif": "image/gif",
        ".svg": "image/svg+xml",
        ".webp": "image/webp",
        ".ico": "image/x-icon",
        ".txt": "text/plain",
        ".pdf": "application/pdf",
    };
    return mimeTypes[ext.toLowerCase()] || "application/octet-stream";
}

function isValidBucketName(name: string): boolean {
  return /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(name);
}

function isValidDatabaseName(name: string): boolean {
  return /^[a-zA-Z][a-zA-Z0-9_-]{1,62}$/.test(name);
}

function isValidIdentifier(name: string): boolean {
  return /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(name);
}

function quoteIdentifier(name: string): string {
  if (!isValidIdentifier(name)) {
    throw new Error(`Invalid SQL identifier: ${name}`);
  }
  return `"${name}"`;
}

function getDatabaseClient(): typeof db {
  return db;
}

function getPhysicalTableName(databaseName: string, tableName: string): string {
  return `v8db_${databaseName}__${tableName}`;
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

async function resolveTableName(databaseName: string, tableName: string): Promise<string> {
  if (databaseName === "global") {
    return tableName;
  }

  const mapping = await db.execute({
    sql: `SELECT physical_name FROM ${TABLE_META_TABLE} WHERE database_name = ? AND table_name = ? LIMIT 1`,
    args: [databaseName, tableName],
  });

  if (mapping.rows.length === 0) {
    throw new Error("Table not found");
  }

  return String((mapping.rows[0] as Record<string, unknown>).physical_name || "");
}

async function rewriteQueryForDatabase(databaseName: string, query: string): Promise<string> {
  if (databaseName === "global") {
    return query;
  }

  const mappings = await db.execute({
    sql: `SELECT table_name, physical_name FROM ${TABLE_META_TABLE} WHERE database_name = ? ORDER BY LENGTH(table_name) DESC`,
    args: [databaseName],
  });

  let rewritten = query;
  for (const row of mappings.rows) {
    const mapping = row as Record<string, unknown>;
    const virtualName = String(mapping.table_name || "");
    const physicalName = String(mapping.physical_name || "");
    if (!virtualName || !physicalName) {
      continue;
    }

    const regex = new RegExp(`\\b${escapeRegex(virtualName)}\\b`, "g");
    rewritten = rewritten.replace(regex, physicalName);
  }

  return rewritten;
}

async function listDatabaseNames(): Promise<string[]> {
  const names = new Set<string>(["global"]);

  const rows = await db.execute(`SELECT name FROM ${DATABASE_META_TABLE} ORDER BY name`);
  for (const row of rows.rows) {
    const name = String((row as Record<string, unknown>).name || "");
    if (name) {
      names.add(name);
    }
  }

  return Array.from(names).sort();
}

async function createDatabase(databaseName: string): Promise<void> {
  if (!isValidDatabaseName(databaseName) || databaseName === "global") {
    throw new Error("Invalid database name");
  }

  const existsResult = await db.execute({
    sql: `SELECT 1 AS ok FROM ${DATABASE_META_TABLE} WHERE name = ? LIMIT 1`,
    args: [databaseName],
  });
  if (existsResult.rows.length > 0) {
    throw new Error("Database already exists");
  }

  await db.execute({
    sql: `INSERT INTO ${DATABASE_META_TABLE} (name) VALUES (?)`,
    args: [databaseName],
  });
}

async function ensureDatabaseExists(databaseName: string): Promise<void> {
  if (!isValidDatabaseName(databaseName) || databaseName === "global") {
    throw new Error("Invalid database name");
  }

  const existsResult = await db.execute({
    sql: `SELECT 1 AS ok FROM ${DATABASE_META_TABLE} WHERE name = ? LIMIT 1`,
    args: [databaseName],
  });

  if (existsResult.rows.length === 0) {
    throw new Error("Database not found");
  }
}

function sqlLiteral(value: unknown): string {
  if (value === null) {
    return "NULL";
  }
  if (typeof value === "number") {
    return `${value}`;
  }
  if (typeof value === "boolean") {
    return value ? "1" : "0";
  }
  return `'${String(value).replaceAll("'", "''")}'`;
}

async function parseRequestPayload(c: Context): Promise<Record<string, unknown>> {
  const contentType = c.req.header("content-type") || "";
  if (contentType.includes("application/json")) {
    const body = await c.req.json().catch(() => ({}));
    return (body && typeof body === "object") ? (body as Record<string, unknown>) : {};
  }

  const body = await c.req.parseBody();
  return Object.fromEntries(Object.entries(body));
}

function parseWhereInput(payload: Record<string, unknown>): { where: string; whereArgs: unknown[] } {
  const where = String(payload.where || "").trim();
  const whereArgsRaw = payload.whereArgs;
  const whereArgs = Array.isArray(whereArgsRaw) ? whereArgsRaw : [];

  if (!where) {
    throw new Error("where is required");
  }

  if (where.includes(";")) {
    throw new Error("Invalid where clause");
  }

  const invalidArg = whereArgs.find((arg) => {
    return arg !== null && ["string", "number", "boolean"].includes(typeof arg) === false;
  });

  if (invalidArg !== undefined) {
    throw new Error("whereArgs must contain only string, number, boolean, or null");
  }

  return { where, whereArgs };
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// ============================================================================
// MIDDLEWARE
// ============================================================================

// Subdomain routing middleware
async function subdomainRouter(c: Context, next: Next) {
    const hostname = c.req.header("host") || "";
    const subdomain = getSubdomain(hostname);

    c.set("subdomain", subdomain);
    c.set("hostname", hostname);

    await next();
}

// Security & Project Stores (M01 & M02)
const adminPasswordHash = config.adminPassword.startsWith("scrypt$")
    ? config.adminPassword
    : hashPassword(config.adminPassword);
const sessionStore = new SessionStore({ filePath: "./storage/sessions.json" });
const loginRateLimiter = new LoginRateLimiter(5, 15 * 60 * 1000);
const apiTokenStore = new ApiTokenStore("./storage/api-tokens.json");
const auditLogger = new AuditLogger("./logs/audit.jsonl");
const projectStore = new ProjectStore("./storage/projects.json");
const cronRegistry = new CronRegistry("./storage/crons.json");
const secretStore = new SecretStore(Deno.env.get("V8BOX_MASTER_KEY") || config.adminPassword, "./storage/secrets.enc.json");
const routeRegistry = new RouteRegistry("./storage/routes.json");
const deploymentStore = new DeploymentStore("./storage/deployments.json", "./storage/artifacts");
const telemetryStore = new TelemetryStore("./logs/telemetry.jsonl");
const backupManager = new BackupManager("./storage/backups");
const workflowEngine = new WorkflowEngine("./storage/workflows.json");
const containerRegistry = new ContainerRegistry("./storage/containers.json");
const vectorStore = new VectorStore("./storage/vectors.json");
const aiGatewayRegistry = new AiGatewayRegistry("./storage/ai-gateway.json", Deno.env.get("V8BOX_MASTER_KEY") || config.adminPassword);
const browserJobRegistry = new BrowserJobRegistry("./storage/browser-jobs.json");
const userStore = new UserStore("./storage/users.json", config.adminPassword);
const cfManager = new CloudflareIntegrationManager("./storage/cloudflare.json");
const workerdManager = new WorkerdRuntimeManager();
const kvJsonStore = new KvJsonStore("./storage/kv-store.json");
const doJsonStore = new DoJsonStore("./storage/do-store.json");
const queueJsonStore = new QueueJsonStore("./storage/queue-store.json");

// Admin authentication middleware (M01: real sessions, rate limiting, bearer tokens)
async function adminAuth(c: Context, next: Next) {
    const clientIp = c.req.header("x-forwarded-for")?.split(",")[0]?.trim() || "local";
    const sessionToken = getCookie(c, "admin_session");
    const authHeader = c.req.header("authorization") || "";

    // 1. Check valid server-side session
    const session = sessionStore.validate(sessionToken);
    if (session) {
        c.set("actor", session.subject);
        await next();
        return;
    }

    // 2. Check scoped Bearer API token
    if (authHeader.startsWith("Bearer ")) {
        const rawToken = authHeader.slice(7).trim();
        const verified = apiTokenStore.verify(rawToken);
        if (verified) {
            c.set("actor", `token:${verified.name}`);
            await next();
            return;
        }
        auditLogger.record({ actor: "anonymous", action: "auth.token", resource: c.req.path, status: "denied", ip: clientIp });
        return c.json<ApiResponse>({ success: false, error: "Invalid or expired API token" }, 401);
    }

    // 3. Handle login attempt with rate limiting & scrypt verification
    if (c.req.method === "POST" && c.req.path === "/admin/login") {
        const rate = loginRateLimiter.check(clientIp);
        if (!rate.allowed) {
            auditLogger.record({ actor: "anonymous", action: "auth.login", resource: "/admin/login", status: "denied", ip: clientIp, detail: "Rate limit exceeded" });
            return c.html(getLoginPage(`Too many login attempts. Retry in ${rate.retryAfterSec}s.`), 429);
        }

        const body = await c.req.parseBody();
        const username = String(body.username || "admin").trim();
        const password = String(body.password || "");
        const authedUser = userStore.authenticate(username, password) ||
            (username === "admin" && verifyPassword(password, adminPasswordHash)
                ? { username: "admin", role: "owner" as UserRole }
                : null);
        if (authedUser) {
            loginRateLimiter.reset(clientIp);
            const created = sessionStore.create(authedUser.username);
            const isHttps = (c.req.header("x-forwarded-proto") || "").includes("https");
            setCookie(c, "admin_session", created.id, {
                httpOnly: true,
                sameSite: "Lax",
                secure: isHttps,
                maxAge: 86400,
                path: "/",
            });
            auditLogger.record({ actor: authedUser.username, action: "auth.login", resource: "/admin/login", status: "success", ip: clientIp });
            return c.redirect("/admin");
        }

        loginRateLimiter.recordFailure(clientIp);
        auditLogger.record({ actor: username || "anonymous", action: "auth.login", resource: "/admin/login", status: "denied", ip: clientIp });
        return c.html(getLoginPage("Invalid username or password"), 401);
    }

    // 4. Reject unauthenticated requests
    const accept = c.req.header("accept") || "";
    if (c.req.path.startsWith("/admin/api/") || accept.includes("application/json")) {
        return c.json<ApiResponse>({ success: false, error: "Unauthorized" }, 401);
    }
    return c.html(getLoginPage(), 401);
}

// ============================================================================
// HONO APP
// ============================================================================

const app = new Hono();

// Apply subdomain router globally
app.use("*", subdomainRouter);

// ============================================================================
// ADMIN ROUTES
// ============================================================================

app.get("/", (c) => isLocalhostMode ? c.redirect("/admin") : c.notFound());
app.get("/admin/login", (c) => c.html(getLoginPage()));
app.post("/admin/login", adminAuth, (c) => c.redirect("/admin"));

app.get("/admin/logout", (c) => {
    const sessionToken = getCookie(c, "admin_session");
    sessionStore.revoke(sessionToken);
    deleteCookie(c, "admin_session");
    auditLogger.record({ actor: "admin", action: "auth.logout", resource: "/admin/logout", status: "success" });
    return c.redirect("/admin/login");
});

// ============================================================================
// M01 & M02 API ROUTES (API Tokens, Audit Logs, Projects)
// ============================================================================

app.get("/admin/api/tokens", adminAuth, (c) => {
    return c.json<ApiResponse>({ success: true, data: { tokens: apiTokenStore.list() } });
});

app.post("/admin/api/tokens", adminAuth, async (c) => {
    const payload = await parseRequestPayload(c);
    const name = String(payload.name || "").trim();
    const scopes = Array.isArray(payload.scopes) ? payload.scopes.map(String) : ["admin:*"];
    const projectId = payload.projectId ? String(payload.projectId) : undefined;
    const ttlDays = payload.ttlDays ? Number(payload.ttlDays) : undefined;
    if (!name) return c.json<ApiResponse>({ success: false, error: "Token name is required" }, 400);
    const { record, plaintextToken } = apiTokenStore.create({ name, scopes, projectId, ttlDays });
    auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "token.create", resource: record.id, status: "success" });
    return c.json<ApiResponse>({ success: true, data: { id: record.id, prefix: record.prefix, token: plaintextToken, scopes: record.scopes } });
});

app.delete("/admin/api/tokens/:id", adminAuth, (c) => {
    const id = c.req.param("id");
    const ok = apiTokenStore.revoke(id);
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Token not found" }, 404);
    auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "token.revoke", resource: id, status: "success" });
    return c.json<ApiResponse>({ success: true });
});

app.get("/admin/api/audit", adminAuth, (c) => {
    const limit = Math.min(Math.max(Number(c.req.query("limit") || "50"), 1), 500);
    return c.json<ApiResponse>({ success: true, data: { events: auditLogger.recent(limit) } });
});

app.get("/admin/api/projects", adminAuth, (c) => {
    return c.json<ApiResponse>({ success: true, data: { projects: projectStore.list() } });
});

app.post("/admin/api/projects", adminAuth, async (c) => {
    try {
        const payload = await parseRequestPayload(c);
        const project = projectStore.create({
            name: String(payload.name || ""),
            slug: payload.slug ? String(payload.slug) : undefined,
            description: payload.description ? String(payload.description) : undefined,
        });
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "project.create", resource: project.slug, status: "success" });
        return c.json<ApiResponse>({ success: true, data: { project } }, 201);
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 400);
    }
});

app.get("/admin/api/projects/:id", adminAuth, (c) => {
    const project = projectStore.get(c.req.param("id"));
    if (!project) return c.json<ApiResponse>({ success: false, error: "Project not found" }, 404);
    return c.json<ApiResponse>({ success: true, data: { project } });
});

app.put("/admin/api/projects/:id", adminAuth, async (c) => {
    try {
        const payload = await parseRequestPayload(c);
        const project = projectStore.update(c.req.param("id"), payload as Record<string, unknown>);
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "project.update", resource: project.slug, status: "success" });
        return c.json<ApiResponse>({ success: true, data: { project } });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 400);
    }
});

app.delete("/admin/api/projects/:id", adminAuth, (c) => {
    const id = c.req.param("id");
    const ok = projectStore.delete(id);
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Project not found" }, 404);
    auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "project.delete", resource: id, status: "success" });
    return c.json<ApiResponse>({ success: true });
});

app.post("/admin/api/projects/:id/resources", adminAuth, async (c) => {
    try {
        const payload = await parseRequestPayload(c);
        const kind = String(payload.kind || "") as ResourceKind;
        const name = String(payload.name || "").trim();
        const project = projectStore.assignResource(c.req.param("id"), kind, name);
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "project.assign_resource", resource: `${project.slug}:${kind}:${name}`, status: "success" });
        return c.json<ApiResponse>({ success: true, data: { project } });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 400);
    }
});

// Admin Dashboard Home - Infrastructure Overview
app.get("/admin", adminAuth, async (c) => {
    const subdomain = c.get("subdomain");
    const hostname = c.get("hostname") || "";
    if (!isLocalhostMode && subdomain !== "admin") {
        return c.text("Access admin via admin.domain.tld", 400);
    }

    const workers: WorkerListItem[] = [];
    const recentLogs: { worker: string; line: string }[] = [];
    try {
        await ensureDir("./functions");
        for await (const entry of Deno.readDir("./functions")) {
            if (entry.isFile && entry.name.endsWith(".ts")) {
                const stat = await Deno.stat(`./functions/${entry.name}`);
                workers.push({
                    name: entry.name,
                    size: stat.size,
                    modified: stat.mtime ? stat.mtime.toISOString().slice(0, 16).replace("T", " ") : undefined,
                });
                const funcName = entry.name.replace(/\.ts$/, "");
                const lines = await readLastLogs(funcName, 3);
                for (const line of lines) {
                    recentLogs.push({ worker: funcName, line });
                }
            }
        }
    } catch {
        // Directory doesn't exist or empty
    }

    let pagesCount = 0;
    try {
        await ensureDir("./storage/pages");
        for await (const entry of Deno.readDir("./storage/pages")) {
            if (entry.isDirectory) pagesCount++;
        }
    } catch {
        // Directory doesn't exist
    }

    let databasesCount: number | null = null;
    try {
        const dbs = await listDatabaseNames();
        databasesCount = dbs.length;
    } catch {
        databasesCount = null;
    }

    let bucketsCount: number | null = null;
    try {
        const buckets = await listAllBuckets();
        bucketsCount = buckets.length;
    } catch {
        bucketsCount = null;
    }

    const dashboardServices = [
        { name: "Worker Runtime", engine: "Deno V8", endpoint: getWorkerBaseUrl(), status: "Connected" as const },
        { name: "SQL Database", engine: "LibSQL", endpoint: config.libsqlUrl, status: databasesCount !== null ? "Connected" as const : "Not Connected" as const },
        { name: "Object Storage", engine: "SeaweedFS S3", endpoint: config.s3Endpoint, status: bucketsCount !== null ? "Connected" as const : "Not Connected" as const },
        { name: "Cache", engine: "Valkey", endpoint: config.valkeyUrl, status: "Configured" as const },
        { name: "Gateway", engine: isLocalhostMode ? "Direct Localhost" : "Caddy Reverse Proxy", endpoint: isLocalhostMode ? `http://localhost:${config.port}` : `https://${config.domain}`, status: "Configured" as const },
    ];

    return c.html(renderDashboardOverviewPage({
        workers,
        pagesCount,
        databasesCount,
        bucketsCount,
        recentLogs: recentLogs.slice(-12),
        services: dashboardServices,
        workerBaseUrl: getWorkerBaseUrl(),
        hostname,
    }));
});

// Workers List Page
app.get("/admin/workers", adminAuth, async (c) => {
    const hostname = c.get("hostname") || "";
    const workers: WorkerListItem[] = [];
    try {
        await ensureDir("./functions");
        for await (const entry of Deno.readDir("./functions")) {
            if (entry.isFile && entry.name.endsWith(".ts")) {
                const stat = await Deno.stat(`./functions/${entry.name}`);
                workers.push({
                    name: entry.name,
                    size: stat.size,
                    modified: stat.mtime ? stat.mtime.toISOString().slice(0, 16).replace("T", " ") : undefined,
                });
            }
        }
    } catch {
        // Directory doesn't exist or empty
    }
    return c.html(renderWorkersListPage(workers, getWorkerBaseUrl(), hostname));
});

// Service Catalog (Read-only)
app.get("/admin/catalog", adminAuth, (c) => {
    return c.html(renderServiceCatalogPage(c.get("hostname") || ""));
});

// Cloudflare Integration & Workerd Runtime UI
app.get("/admin/cloudflare", adminAuth, async (c) => {
    const health = await workerdManager.health();
    return c.html(renderCloudflareIntegrationPage(c.get("hostname") || "", cfManager.getSafeConfig(), health.status));
});

app.get("/admin/users", adminAuth, (c) => c.html(renderUsersPage(userStore.list(), c.get("hostname") || "")));

app.post("/admin/api/users", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const user = userStore.create({
            username: String(p.username || ""),
            password: String(p.password || ""),
            role: (String(p.role || "developer") as UserRole),
            workspaceId: p.workspaceId ? String(p.workspaceId) : "default",
        });
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "user.create", resource: user.username, status: "success" });
        return c.json<ApiResponse>({ success: true, data: { user } }, 201);
    } catch (e) {
        return c.json<ApiResponse>({ success: false, error: String(e) }, 400);
    }
});

app.delete("/admin/api/users/:id", adminAuth, (c) => {
    const ok = userStore.delete(c.req.param("id"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Cannot delete user" }, 400);
    return c.json<ApiResponse>({ success: true });
});

app.get("/admin/api/workerd/health", adminAuth, async (c) => {
    return c.json<ApiResponse>({ success: true, data: await workerdManager.health() });
});

app.post("/admin/api/cloudflare/config", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const updated = cfManager.configure({
        enabled: Boolean(p.enabled),
        mode: (String(p.mode || "standalone-local") as DeploymentMode),
        accountId: p.accountId ? String(p.accountId) : undefined,
        zoneId: p.zoneId ? String(p.zoneId) : undefined,
    });
    return c.json<ApiResponse>({ success: true, data: updated });
});

app.post("/admin/api/cloudflare/verify", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const res = await cfManager.verifyToken(String(p.token || ""));
    if (!res.ok) return c.json<ApiResponse>({ success: false, error: res.error }, 400);
    return c.json<ApiResponse>({ success: true, data: { status: res.status } });
});

// M18 Interactive APIs
app.post("/admin/api/workflows", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const run = await workflowEngine.execute(String(p.name || "workflow"), [
        { name: "init", run: () => ({ ok: true }) },
        { name: "complete", run: () => ({ timestamp: new Date().toISOString() }) },
    ]);
    return c.json<ApiResponse>({ success: true, data: { run } }, 201);
});

app.post("/admin/api/containers", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const rec = containerRegistry.register(
        String(p.name || ""),
        String(p.image || ""),
        Number(p.port || 8080),
        {
            sourceType: p.sourceType === "git" ? "git" : "image",
            gitUrl: p.gitUrl ? String(p.gitUrl) : undefined,
            branch: p.branch ? String(p.branch) : "main",
            buildCommand: p.buildCommand ? String(p.buildCommand) : undefined,
            startCommand: p.startCommand ? String(p.startCommand) : undefined,
            envVars: p.envVars ? String(p.envVars) : undefined,
        },
    );
    return c.json<ApiResponse>({ success: true, data: { container: rec } }, 201);
});

app.get("/admin/api/containers/ssh-key", adminAuth, async (c) => {
    const pubPath = "./storage/ssh/id_ed25519.pub";
    if (!await exists(pubPath)) {
        return c.json<ApiResponse>({ success: true, data: { exists: false, publicKey: "" } });
    }
    const publicKey = (await Deno.readTextFile(pubPath)).trim();
    return c.json<ApiResponse>({ success: true, data: { exists: true, publicKey } });
});

app.post("/admin/api/containers/ssh-key", adminAuth, async (c) => {
    await ensureDir("./storage/ssh");
    const privPath = "./storage/ssh/id_ed25519";
    const pubPath = "./storage/ssh/id_ed25519.pub";
    if (!await exists(privPath)) {
        const cmd = new Deno.Command("ssh-keygen", {
            args: ["-t", "ed25519", "-C", "v8box-deploy", "-f", privPath, "-N", ""],
        });
        const { code, stderr } = await cmd.output();
        if (code !== 0) {
            return c.json<ApiResponse>({ success: false, error: new TextDecoder().decode(stderr) }, 500);
        }
        await Deno.chmod(privPath, 0o600);
    }
    const publicKey = (await Deno.readTextFile(pubPath)).trim();
    return c.json<ApiResponse>({ success: true, data: { exists: true, publicKey } });
});

app.post("/admin/api/containers/:id/deploy", adminAuth, async (c) => {
    const id = c.req.param("id");
    const rec = containerRegistry.get(id);
    if (!rec) return c.json<ApiResponse>({ success: false, error: "Container not found" }, 404);

    if (rec.sourceType === "git" && rec.gitUrl) {
        const safeDir = rec.name.replace(/[^a-zA-Z0-9_-]/g, "_");
        const repoDir = `./storage/containers/${safeDir}`;
        const branch = rec.branch || "main";
        await ensureDir(repoDir);

        // Try native git first (with SSH Deploy Key if present); fallback to GitHub archive ZIP
        try {
            const isCloned = await exists(`${repoDir}/.git`);
            const sshKeyPath = "./storage/ssh/id_ed25519";
            const env: Record<string, string> = {};
            if (await exists(sshKeyPath)) {
                env["GIT_SSH_COMMAND"] = `ssh -i ${sshKeyPath} -o StrictHostKeyChecking=accept-new -o BatchMode=yes`;
            }
            const cmd = isCloned
                ? new Deno.Command("git", { args: ["-C", repoDir, "pull", "origin", branch], env })
                : new Deno.Command("git", { args: ["clone", "--depth", "1", "-b", branch, rec.gitUrl, repoDir], env });
            const { code, stdout, stderr } = await cmd.output();
            const log = (new TextDecoder().decode(stdout) + "\n" + new TextDecoder().decode(stderr)).trim();
            if (code === 0) {
                const updated = containerRegistry.update(id, { status: "running", lastDeployAt: new Date().toISOString(), lastLog: log || "Git deploy succeeded" });
                return c.json<ApiResponse>({ success: true, data: { container: updated } });
            }
            throw new Error(log || `git exited with code ${code}`);
        } catch (gitErr) {
            // Fallback: fetch ZIP archive directly (works in minimal Deno Alpine without git binary)
            const ghMatch = rec.gitUrl.replace(/\.git$/, "").match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)$/);
            if (ghMatch) {
                try {
                    const zipUrl = `https://github.com/${ghMatch[1]}/${ghMatch[2]}/archive/refs/heads/${encodeURIComponent(branch)}.zip`;
                    const resp = await fetch(zipUrl);
                    if (!resp.ok) throw new Error(`Archive fetch HTTP ${resp.status}`);
                    const buf = await resp.arrayBuffer();
                    const zip = new JSZip();
                    await zip.loadAsync(buf);
                    let extracted = 0;
                    for (const [filename, entry] of Object.entries(zip.files)) {
                        if (entry.dir) continue;
                        const stripped = filename.split("/").slice(1).join("/");
                        if (!stripped) continue;
                        const outPath = join(repoDir, stripped);
                        await ensureDir(join(repoDir, ...stripped.split("/").slice(0, -1)));
                        await Deno.writeFile(outPath, await entry.async("uint8array"));
                        extracted++;
                    }
                    const updated = containerRegistry.update(id, {
                        status: "running",
                        lastDeployAt: new Date().toISOString(),
                        lastLog: `Fetched ${zipUrl} and extracted ${extracted} files to ${repoDir}`,
                    });
                    return c.json<ApiResponse>({ success: true, data: { container: updated } });
                } catch (zipErr) {
                    const msg = `Git unavailable (${String(gitErr)}); Archive fallback failed: ${String(zipErr)}`;
                    const updated = containerRegistry.update(id, { status: "failed", lastDeployAt: new Date().toISOString(), lastLog: msg });
                    return c.json<ApiResponse>({ success: false, error: msg, data: { container: updated } }, 500);
                }
            }
            const updated = containerRegistry.update(id, { status: "failed", lastDeployAt: new Date().toISOString(), lastLog: String(gitErr) });
            return c.json<ApiResponse>({ success: false, error: String(gitErr), data: { container: updated } }, 500);
        }
    }

    const updated = containerRegistry.update(id, {
        status: "running",
        lastDeployAt: new Date().toISOString(),
        lastLog: `Image ${rec.image} deployed and ready on port ${rec.port}`,
    });
    return c.json<ApiResponse>({ success: true, data: { container: updated } });
});

app.put("/admin/api/containers/:id", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const rec = containerRegistry.update(c.req.param("id"), p as Record<string, unknown>);
        return c.json<ApiResponse>({ success: true, data: { container: rec } });
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.delete("/admin/api/containers/:id", adminAuth, (c) => {
    const ok = containerRegistry.delete(c.req.param("id"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Container not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.post("/admin/api/vector", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    if (!Array.isArray(p.values)) return c.json<ApiResponse>({ success: false, error: "values must be number[]" }, 400);
    vectorStore.upsert(String(p.namespace || "default"), String(p.id || ""), p.values.map(Number));
    return c.json<ApiResponse>({ success: true }, 201);
});

app.delete("/admin/api/vector/:ns", adminAuth, (c) => {
    const ok = vectorStore.deleteNamespace(c.req.param("ns"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Namespace not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.post("/admin/api/ai-gateway", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const rec = aiGatewayRegistry.addProvider({
        name: String(p.name || p.provider || "AI Provider"),
        provider: (String(p.provider || "openai-compatible") as AiProviderKind),
        endpoint: p.endpoint ? String(p.endpoint) : undefined,
        defaultModel: p.defaultModel ? String(p.defaultModel) : undefined,
        accountId: p.accountId ? String(p.accountId) : undefined,
        apiKey: p.apiKey ? String(p.apiKey) : undefined,
        enabled: true,
    });
    auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "ai_provider.create", resource: `${rec.provider}:${rec.name}`, status: "success" });
    return c.json<ApiResponse>({ success: true, data: { provider: rec } }, 201);
});

app.put("/admin/api/ai-gateway/:id", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const rec = aiGatewayRegistry.updateProvider(c.req.param("id"), p as Record<string, unknown>);
        return c.json<ApiResponse>({ success: true, data: { provider: rec } });
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.delete("/admin/api/ai-gateway/:id", adminAuth, (c) => {
    const ok = aiGatewayRegistry.deleteProvider(c.req.param("id"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Provider not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.post("/admin/api/ai-gateway/chat", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const reqSpec = aiGatewayRegistry.buildUpstreamRequest(
            String(p.providerId || ""),
            String(p.prompt || ""),
            p.model ? String(p.model) : undefined,
        );
        const upstream = await fetch(reqSpec.url, {
            method: "POST",
            headers: reqSpec.headers,
            body: JSON.stringify(reqSpec.body),
        });
        const data = await upstream.json().catch(() => ({ status: upstream.status }));
        return c.json<ApiResponse>({ success: upstream.ok, data }, upstream.ok ? 200 : 502);
    } catch (e) {
        return c.json<ApiResponse>({ success: false, error: String(e) }, 400);
    }
});

app.post("/admin/api/browser", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const rec = browserJobRegistry.enqueue(String(p.url || ""), (String(p.action || "screenshot") as "screenshot" | "pdf" | "scrape"));
    return c.json<ApiResponse>({ success: true, data: { job: rec } }, 201);
});

app.delete("/admin/api/browser/:id", adminAuth, (c) => {
    const ok = browserJobRegistry.delete(c.req.param("id"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Job not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.post("/admin/api/cron", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const rec = cronRegistry.create(String(p.workerName || ""), String(p.expression || ""));
        return c.json<ApiResponse>({ success: true, data: { schedule: rec } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.put("/admin/api/cron/:id", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const rec = cronRegistry.update(c.req.param("id"), p as { expression?: string; enabled?: boolean });
        return c.json<ApiResponse>({ success: true, data: { schedule: rec } });
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.delete("/admin/api/cron/:id", adminAuth, (c) => {
    const ok = cronRegistry.delete(c.req.param("id"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Schedule not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.delete("/admin/api/routes/:id", adminAuth, (c) => {
    const ok = routeRegistry.delete(c.req.param("id"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Route not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.delete("/admin/api/secrets/:projectId/:env/:key", adminAuth, (c) => {
    const ok = secretStore.delete(
        c.req.param("projectId"),
        c.req.param("env") as "development" | "staging" | "production",
        c.req.param("key"),
    );
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Secret not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.post("/admin/api/routes", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const rec = routeRegistry.add({
            projectId: String(p.projectId || "default"),
            hostname: String(p.hostname || ""),
            pattern: String(p.pattern || "/*"),
            targetType: (String(p.targetType || "worker") as "worker" | "pages"),
            targetName: String(p.targetName || ""),
            tlsMode: (String(p.tlsMode || "local") as "local" | "caddy-auto" | "cloudflare"),
        });
        return c.json<ApiResponse>({ success: true, data: { route: rec } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.post("/admin/api/secrets", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const res = secretStore.put(
            String(p.projectId || "default"),
            (String(p.environment || "production") as "development" | "staging" | "production"),
            String(p.key || ""),
            String(p.value || ""),
        );
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "secret.put", resource: `${p.projectId}:${res.key}`, status: "success" });
        return c.json<ApiResponse>({ success: true, data: res }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.post("/admin/api/backups", adminAuth, (c) => {
    const manifest = backupManager.createBackup([
        { label: "functions", dir: "./functions" },
        { label: "pages", dir: "./storage/pages" },
    ]);
    auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "backup.create", resource: manifest.id, status: "success" });
    return c.json<ApiResponse>({ success: true, data: { manifest } }, 201);
});

// Active Platform UI Routes (M02-M17)
app.get("/admin/projects", adminAuth, (c) => c.html(renderProjectsPage(projectStore.list(), c.get("hostname") || "")));
app.get("/admin/cron", adminAuth, (c) => c.html(renderCronPage(cronRegistry.list(), c.get("hostname") || "")));
app.get("/admin/kv", adminAuth, (c) => c.html(renderKvPage(kvJsonStore.list(), c.get("hostname") || "")));
app.post("/admin/api/kv", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        kvJsonStore.put(String(p.namespace || ""), String(p.key || ""), String(p.value ?? ""), p.ttlSec ? Number(p.ttlSec) : undefined);
        return c.json<ApiResponse>({ success: true }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});
app.delete("/admin/api/kv/:ns/:key", adminAuth, (c) => {
    kvJsonStore.delete(c.req.param("ns"), c.req.param("key"));
    return c.json<ApiResponse>({ success: true });
});

app.get("/admin/durable-objects", adminAuth, (c) => c.html(renderDurableObjectsPage(doJsonStore.list(), c.get("hostname") || "")));
app.post("/admin/api/durable-objects", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        doJsonStore.put(String(p.namespace || ""), String(p.objectId || ""), String(p.key || ""), String(p.value ?? ""));
        return c.json<ApiResponse>({ success: true }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});
app.delete("/admin/api/durable-objects/:ns/:oid/:key", adminAuth, (c) => {
    doJsonStore.delete(c.req.param("ns"), c.req.param("oid"), c.req.param("key"));
    return c.json<ApiResponse>({ success: true });
});

app.get("/admin/queues", adminAuth, (c) => c.html(renderQueuesPage(queueJsonStore.list(), c.get("hostname") || "")));
app.post("/admin/api/queues", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const msg = queueJsonStore.enqueue(String(p.queue || "default"), String(p.body || ""));
        return c.json<ApiResponse>({ success: true, data: { message: msg } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});
app.post("/admin/api/queues/:id/ack", adminAuth, (c) => {
    queueJsonStore.ack(c.req.param("id"));
    return c.json<ApiResponse>({ success: true });
});
app.delete("/admin/api/queues/:id", adminAuth, (c) => {
    queueJsonStore.delete(c.req.param("id"));
    return c.json<ApiResponse>({ success: true });
});
app.get("/admin/routes", adminAuth, (c) => c.html(renderRoutesPage(routeRegistry.list(), c.get("hostname") || "")));
app.get("/admin/tokens", adminAuth, (c) => c.html(renderTokensPage(apiTokenStore.list(), c.get("hostname") || "")));
app.get("/admin/secrets", adminAuth, (c) => c.html(renderSecretsPage(secretStore.listMasked(), c.get("hostname") || "")));
app.get("/admin/audit", adminAuth, (c) => c.html(renderAuditPage(auditLogger.recent(50), c.get("hostname") || "")));
app.get("/admin/observability", adminAuth, (c) => c.html(renderObservabilityPage(telemetryStore.summarize(), telemetryStore.recent(50), c.get("hostname") || "")));
app.get("/admin/deployments", adminAuth, (c) => c.html(renderDeploymentsPage(deploymentStore.list(), c.get("hostname") || "")));

app.post("/admin/api/deployments", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const targetName = String(p.targetName || "").trim();
        const targetType = (String(p.targetType || "worker") as "worker" | "pages");
        const environment = (String(p.environment || "production") as "preview" | "production");
        if (!targetName) return c.json<ApiResponse>({ success: false, error: "targetName is required" }, 400);
        let content = `snapshot:${targetType}:${targetName}:${new Date().toISOString()}`;
        if (targetType === "worker" && await exists(`./functions/${targetName}`)) {
            content = await Deno.readTextFile(`./functions/${targetName}`);
        }
        const dep = deploymentStore.create({
            projectId: String(p.projectId || "default"),
            targetType,
            targetName,
            content,
            environment,
            creator: String(c.get("actor") || "admin"),
        });
        return c.json<ApiResponse>({ success: true, data: { deployment: dep } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.post("/admin/api/deployments/:id/rollback", adminAuth, (c) => {
    try {
        const dep = deploymentStore.rollback(c.req.param("id"));
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "deployment.rollback", resource: `${dep.targetName}:v${dep.version}`, status: "success" });
        return c.json<ApiResponse>({ success: true, data: { deployment: dep } });
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.get("/admin/settings", adminAuth, async (c) => {
    const workerd = await workerdManager.health();
    return c.html(renderSystemSettingsPage([
        { category: "Runtime", key: "Domain", value: config.domain },
        { category: "Runtime", key: "Port", value: String(config.port) },
        { category: "Runtime", key: "Workerd Status", value: `${workerd.status} (${workerd.binaryPath})` },
        { category: "Data", key: "LibSQL URL", value: config.libsqlUrl },
        { category: "Data", key: "Valkey URL", value: config.valkeyUrl },
        { category: "Data", key: "S3 Endpoint", value: config.s3Endpoint },
        { category: "Storage", key: "Default S3 Bucket", value: config.s3DefaultBucket },
        { category: "Security", key: "Auth Mode", value: "Multi-User (scrypt + 256-bit sessions)" },
    ], c.get("hostname") || ""));
});
app.get("/admin/backups", adminAuth, (c) => c.html(renderBackupsPage(backupManager.listBackups(), c.get("hostname") || "")));
app.get("/admin/workflows", adminAuth, (c) => c.html(renderWorkflowsPage(workflowEngine.list(), c.get("hostname") || "")));
app.get("/admin/containers", adminAuth, (c) => c.html(renderContainersPage(containerRegistry.list(), c.get("hostname") || "")));
app.get("/admin/vector", adminAuth, (c) => c.html(renderVectorPage(vectorStore.listNamespaces(), c.get("hostname") || "")));
app.get("/admin/ai-gateway", adminAuth, (c) => c.html(renderAiGatewayPage(aiGatewayRegistry.list(), c.get("hostname") || "")));
app.get("/admin/workers-ai", adminAuth, (c) => c.html(renderWorkersAiPage(aiGatewayRegistry.list(), c.get("hostname") || "")));
app.get("/admin/browser", adminAuth, (c) => c.html(renderBrowserAutomationPage(browserJobRegistry.list(), c.get("hostname") || "")));
app.get("/metrics", adminAuth, (c) => c.text(telemetryStore.toPrometheusText(), 200, { "Content-Type": "text/plain; version=0.0.4" }));

// Worker Detail - Code Editor + Logs
app.get("/admin/worker/:name", adminAuth, async (c) => {
    const name = c.req.param("name");

    if (!isValidName(name.replace(".ts", ""))) {
        return c.json<ApiResponse>({ success: false, error: "Invalid worker name" }, 400);
    }

    const filePath = `./functions/${name}`;

    let code = "";
    if (await exists(filePath)) {
        code = await Deno.readTextFile(filePath);
    } else {
        code = `// New worker: ${name}\nexport default async function handler({ db, cache, s3 }, params) {\n  return { message: "Hello from ${name}" };\n}\n`;
    }

    const logs = await readLastLogs(name.replace(".ts", ""));

    return c.html(getWorkerEditorPage(name, code, logs));
});

// Save Worker Code
app.post("/admin/worker/:name", adminAuth, async (c) => {
    const name = c.req.param("name");

    if (!isValidName(name.replace(".ts", ""))) {
        return c.json<ApiResponse>({ success: false, error: "Invalid worker name" }, 400);
    }

    const body = await c.req.parseBody();
    const code = body.code as string;

    await ensureDir("./functions");
    await Deno.writeTextFile(`./functions/${name}`, code);

    // M13: Record immutable versioned deployment on Worker save
    deploymentStore.create({
        projectId: "default",
        targetType: "worker",
        targetName: name,
        content: code,
        creator: String(c.get("actor") || "admin"),
    });

    return c.json<ApiResponse>({ success: true });
});

// Delete Worker
app.delete("/admin/worker/:name", adminAuth, async (c) => {
    const name = c.req.param("name");

    if (!isValidName(name.replace(".ts", ""))) {
        return c.json<ApiResponse>({ success: false, error: "Invalid worker name" }, 400);
    }

    try {
        await Deno.remove(`./functions/${name}`);
        return c.json<ApiResponse>({ success: true });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
    }
});

// Pages Manager
app.get("/admin/pages", adminAuth, async (c) => {
    const projects: PageProject[] = [];

    try {
        await ensureDir("./storage/pages");
        for await (const entry of Deno.readDir("./storage/pages")) {
            if (entry.isDirectory) {
                let fileCount = 0;
                for await (const _ of Deno.readDir(`./storage/pages/${entry.name}`)) {
                    fileCount++;
                }
                projects.push({
                    name: entry.name,
                    path: `./storage/pages/${entry.name}`,
                    files: fileCount,
                });
            }
        }
    } catch {
        // Directory doesn't exist
    }

    return c.html(getPagesManagerPage(projects));
});

// Upload & Auto-Unzip Pages
app.post("/admin/pages/upload", adminAuth, async (c) => {
    const body = await c.req.parseBody();
    const file = body.file as File;
    const projectName = (body.project_name as string) || file.name.replace(".zip", "");

    if (!isValidName(projectName)) {
        return c.json<ApiResponse>({ success: false, error: "Invalid project name" }, 400);
    }

    try {
        // Read ZIP file
        const arrayBuffer = await file.arrayBuffer();
        const zip = new JSZip();
        await zip.loadAsync(arrayBuffer);

        // M01: Validate ZIP entries against path traversal, file count, and size limits
        const entryMetas = Object.entries(zip.files).map(([filename, zipEntry]) => ({
            name: filename,
            dir: zipEntry.dir,
            size: (zipEntry as unknown as { _data?: { uncompressedSize?: number } })._data?.uncompressedSize || 0,
        }));
        const zipCheck = validateZipEntries(entryMetas);
        if (!zipCheck.ok) {
            return c.json<ApiResponse>({ success: false, error: zipCheck.error }, 400);
        }

        // Extract to project folder
        const projectPath = `./storage/pages/${projectName}`;
        await ensureDir(projectPath);

        // Extract all files
        for (const [filename, zipEntry] of Object.entries(zip.files)) {
            if (!zipEntry.dir) {
                const content = await zipEntry.async("uint8array");
                const filePath = join(projectPath, filename);
                await ensureDir(join(projectPath, ...filename.split("/").slice(0, -1)));
                await Deno.writeFile(filePath, content);
            }
        }

        return c.json<ApiResponse>({ success: true, data: { projectName } });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
    }
});

// Delete Pages Project
app.delete("/admin/pages/:name", adminAuth, async (c) => {
    const name = c.req.param("name");

    if (!isValidName(name)) {
        return c.json<ApiResponse>({ success: false, error: "Invalid project name" }, 400);
    }

    try {
        await Deno.remove(`./storage/pages/${name}`, { recursive: true });
        return c.json<ApiResponse>({ success: true });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
    }
});

// Database Explorer
app.get("/admin/database", adminAuth, (c) => {
    return c.html(getDatabaseExplorerPage());
});

app.get("/admin/database/databases", adminAuth, async (c) => {
  const databases = await listDatabaseNames();
  return c.json<ApiResponse>({ success: true, data: { databases } });
});

app.post("/admin/database/databases", adminAuth, async (c) => {
  const payload = await parseRequestPayload(c);
  const databaseName = String(payload.name || "").trim();

  if (!isValidDatabaseName(databaseName) || databaseName === "global") {
    return c.json<ApiResponse>({ success: false, error: "Invalid database name" }, 400);
  }

  try {
    await createDatabase(databaseName);
    return c.json<ApiResponse>({ success: true, data: { database: databaseName } });
  } catch (error) {
    return c.json<ApiResponse>({ success: false, error: String(error) }, 400);
  }
});

app.delete("/admin/database/databases/:database", adminAuth, async (c) => {
  const databaseName = c.req.param("database");

  if (!isValidDatabaseName(databaseName) || databaseName === "global") {
    return c.json<ApiResponse>({ success: false, error: "Invalid database name" }, 400);
  }

  try {
    await ensureDatabaseExists(databaseName);

    const mappingRows = await db.execute({
      sql: `SELECT physical_name FROM ${TABLE_META_TABLE} WHERE database_name = ?`,
      args: [databaseName],
    });

    for (const row of mappingRows.rows) {
      const physicalName = String((row as Record<string, unknown>).physical_name || "");
      if (physicalName) {
        await db.execute(`DROP TABLE IF EXISTS ${quoteIdentifier(physicalName)}`);
      }
    }

    await db.execute({
      sql: `DELETE FROM ${TABLE_META_TABLE} WHERE database_name = ?`,
      args: [databaseName],
    });

    await db.execute({
      sql: `DELETE FROM ${DATABASE_META_TABLE} WHERE name = ?`,
      args: [databaseName],
    });

    return c.json<ApiResponse>({ success: true, data: { database: databaseName } });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 500;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.get("/admin/database/databases/:database/tables", adminAuth, async (c) => {
  const databaseName = c.req.param("database");

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    let tables: string[] = [];
    if (databaseName === "global") {
      const result = await db.execute(
        `SELECT name FROM sqlite_master
         WHERE type = 'table'
           AND name NOT LIKE 'sqlite_%'
           AND name NOT LIKE 'v8db_%'
           AND name NOT IN ('${DATABASE_META_TABLE}', '${TABLE_META_TABLE}')
         ORDER BY name`
      );

      tables = result.rows
        .map((row) => String((row as Record<string, unknown>).name || ""))
        .filter(Boolean);
    } else {
      const result = await db.execute({
        sql: `SELECT table_name FROM ${TABLE_META_TABLE} WHERE database_name = ? ORDER BY table_name`,
        args: [databaseName],
      });

      tables = result.rows
        .map((row) => String((row as Record<string, unknown>).table_name || ""))
        .filter(Boolean);
    }

    return c.json<ApiResponse>({ success: true, data: { database: databaseName, tables } });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.post("/admin/database/databases/:database/tables", adminAuth, async (c) => {
  const databaseName = c.req.param("database");

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const payload = await parseRequestPayload(c);
    const tableName = String(payload.tableName || "").trim();
    const columns = Array.isArray(payload.columns) ? payload.columns as Array<Record<string, unknown>> : [];

    if (!isValidIdentifier(tableName)) {
      return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
    }

    if (columns.length === 0) {
      return c.json<ApiResponse>({ success: false, error: "Columns are required" }, 400);
    }

    const definitions = columns.map((column) => {
      const columnName = String(column.name || "").trim();
      const rawType = String(column.type || "TEXT").trim().toUpperCase();
      const nullable = Boolean(column.nullable ?? true);
      const primaryKey = Boolean(column.primaryKey ?? false);
      const unique = Boolean(column.unique ?? false);
      const autoIncrement = Boolean(column.autoIncrement ?? false);
      const hasDefault = Object.prototype.hasOwnProperty.call(column, "default");
      const defaultValue = column.default;

      if (!isValidIdentifier(columnName)) {
        throw new Error(`Invalid column name: ${columnName}`);
      }

      if (!/^[A-Z][A-Z0-9_()]*$/.test(rawType)) {
        throw new Error(`Invalid column type: ${rawType}`);
      }

      let definition = `${quoteIdentifier(columnName)} ${rawType}`;

      if (primaryKey) {
        definition += " PRIMARY KEY";
      }

      if (autoIncrement) {
        definition += " AUTOINCREMENT";
      }

      if (!nullable) {
        definition += " NOT NULL";
      }

      if (unique) {
        definition += " UNIQUE";
      }

      if (hasDefault) {
        definition += ` DEFAULT ${sqlLiteral(defaultValue)}`;
      }

      return definition;
    });

    let targetTableName = tableName;
    if (databaseName !== "global") {
      const existing = await db.execute({
        sql: `SELECT 1 AS ok FROM ${TABLE_META_TABLE} WHERE database_name = ? AND table_name = ? LIMIT 1`,
        args: [databaseName, tableName],
      });
      if (existing.rows.length > 0) {
        return c.json<ApiResponse>({ success: false, error: "Table already exists" }, 400);
      }

      targetTableName = getPhysicalTableName(databaseName, tableName);
    }

    const sql = `CREATE TABLE IF NOT EXISTS ${quoteIdentifier(targetTableName)} (${definitions.join(", ")})`;
    await db.execute(sql);

    if (databaseName !== "global") {
      await db.execute({
        sql: `INSERT INTO ${TABLE_META_TABLE} (database_name, table_name, physical_name) VALUES (?, ?, ?)`,
        args: [databaseName, tableName, targetTableName],
      });
    }

    return c.json<ApiResponse>({ success: true, data: { database: databaseName, table: tableName } });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.delete("/admin/database/databases/:database/tables/:table", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);
    await db.execute(`DROP TABLE IF EXISTS ${quoteIdentifier(targetTableName)}`);

    if (databaseName !== "global") {
      await db.execute({
        sql: `DELETE FROM ${TABLE_META_TABLE} WHERE database_name = ? AND table_name = ?`,
        args: [databaseName, tableName],
      });
    }

    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.post("/admin/database/databases/:database/tables/:table/rows", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const payload = await parseRequestPayload(c);
    const data = payload.data as Record<string, unknown> | undefined;

    if (!data || typeof data !== "object") {
      return c.json<ApiResponse>({ success: false, error: "Body data is required" }, 400);
    }

    const entries = Object.entries(data);
    const targetDb = getDatabaseClient();
    let result;

    if (entries.length === 0) {
      result = await targetDb.execute(`INSERT INTO ${quoteIdentifier(targetTableName)} DEFAULT VALUES`);
    } else {
      const invalidColumn = entries.find(([column]) => !isValidIdentifier(column));
      if (invalidColumn) {
        return c.json<ApiResponse>({ success: false, error: `Invalid column name: ${invalidColumn[0]}` }, 400);
      }

      const columnsSql = entries.map(([column]) => quoteIdentifier(column)).join(", ");
      const valuesSql = entries.map(() => "?").join(", ");
      const args = entries.map(([, value]) => value);

      result = await targetDb.execute({
        sql: `INSERT INTO ${quoteIdentifier(targetTableName)} (${columnsSql}) VALUES (${valuesSql})`,
        args,
      });
    }

    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
        lastInsertRowid: result.lastInsertRowid !== undefined && result.lastInsertRowid !== null
          ? String(result.lastInsertRowid)
          : null,
        rowsAffected: result.rowsAffected,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.get("/admin/database/databases/:database/tables/:table/rows", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  const limitRaw = Number(c.req.query("limit") || "100");
  const offsetRaw = Number(c.req.query("offset") || "0");
  const orderBy = c.req.query("orderBy");
  const orderRaw = String(c.req.query("order") || "ASC").toUpperCase();

  const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), 1000) : 100;
  const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
  const order = orderRaw === "DESC" ? "DESC" : "ASC";

  if (orderBy && !isValidIdentifier(orderBy)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid orderBy column" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const targetDb = getDatabaseClient();
    const orderClause = orderBy ? ` ORDER BY ${quoteIdentifier(orderBy)} ${order}` : "";
    const sql = `SELECT * FROM ${quoteIdentifier(targetTableName)}${orderClause} LIMIT ? OFFSET ?`;

    const result = await targetDb.execute({ sql, args: [limit, offset] });
    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
        rows: result.rows,
        columns: result.columns,
        rowCount: result.rows.length,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.get("/admin/database/databases/:database/tables/:table/rows/:id", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");
  const id = c.req.param("id");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const targetDb = getDatabaseClient();
    const result = await targetDb.execute({
      sql: `SELECT * FROM ${quoteIdentifier(targetTableName)} WHERE id = ? LIMIT 1`,
      args: [id],
    });

    if (result.rows.length === 0) {
      return c.json<ApiResponse>({ success: false, error: "Row not found" }, 404);
    }

    return c.json<ApiResponse>({ success: true, data: { row: result.rows[0] } });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.post("/admin/database/databases/:database/tables/:table/rows/search", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const payload = await parseRequestPayload(c);
    const { where, whereArgs } = parseWhereInput(payload);

    const limitRaw = Number(payload.limit ?? 100);
    const offsetRaw = Number(payload.offset ?? 0);
    const orderBy = payload.orderBy ? String(payload.orderBy).trim() : "";
    const orderRaw = String(payload.order || "ASC").toUpperCase();

    const limit = Number.isFinite(limitRaw) ? Math.min(Math.max(limitRaw, 1), 1000) : 100;
    const offset = Number.isFinite(offsetRaw) ? Math.max(offsetRaw, 0) : 0;
    const order = orderRaw === "DESC" ? "DESC" : "ASC";

    if (orderBy && !isValidIdentifier(orderBy)) {
      return c.json<ApiResponse>({ success: false, error: "Invalid orderBy column" }, 400);
    }

    const orderClause = orderBy ? ` ORDER BY ${quoteIdentifier(orderBy)} ${order}` : "";
    const sql = `SELECT * FROM ${quoteIdentifier(targetTableName)} WHERE ${where}${orderClause} LIMIT ? OFFSET ?`;

    const targetDb = getDatabaseClient();
    const result = await targetDb.execute({ sql, args: [...whereArgs, limit, offset] });

    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
        rows: result.rows,
        columns: result.columns,
        rowCount: result.rows.length,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.put("/admin/database/databases/:database/tables/:table/rows", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const payload = await parseRequestPayload(c);
    const data = payload.data as Record<string, unknown> | undefined;
    if (!data || typeof data !== "object") {
      return c.json<ApiResponse>({ success: false, error: "Body data is required" }, 400);
    }

    const entries = Object.entries(data);
    if (entries.length === 0) {
      return c.json<ApiResponse>({ success: false, error: "No columns to update" }, 400);
    }

    const invalidColumn = entries.find(([column]) => !isValidIdentifier(column));
    if (invalidColumn) {
      return c.json<ApiResponse>({ success: false, error: `Invalid column name: ${invalidColumn[0]}` }, 400);
    }

    const { where, whereArgs } = parseWhereInput(payload);
    const setClause = entries.map(([column]) => `${quoteIdentifier(column)} = ?`).join(", ");
    const args = [...entries.map(([, value]) => value), ...whereArgs];

    const targetDb = getDatabaseClient();
    const result = await targetDb.execute({
      sql: `UPDATE ${quoteIdentifier(targetTableName)} SET ${setClause} WHERE ${where}`,
      args,
    });

    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
        rowsAffected: result.rowsAffected,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.delete("/admin/database/databases/:database/tables/:table/rows", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const payload = await parseRequestPayload(c);
    const { where, whereArgs } = parseWhereInput(payload);

    const targetDb = getDatabaseClient();
    const result = await targetDb.execute({
      sql: `DELETE FROM ${quoteIdentifier(targetTableName)} WHERE ${where}`,
      args: whereArgs,
    });

    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
        rowsAffected: result.rowsAffected,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.put("/admin/database/databases/:database/tables/:table/rows/:id", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");
  const id = c.req.param("id");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const payload = await parseRequestPayload(c);
    const data = payload.data as Record<string, unknown> | undefined;
    if (!data || typeof data !== "object") {
      return c.json<ApiResponse>({ success: false, error: "Body data is required" }, 400);
    }

    const entries = Object.entries(data);
    if (entries.length === 0) {
      return c.json<ApiResponse>({ success: false, error: "No columns to update" }, 400);
    }

    const invalidColumn = entries.find(([column]) => !isValidIdentifier(column));
    if (invalidColumn) {
      return c.json<ApiResponse>({ success: false, error: `Invalid column name: ${invalidColumn[0]}` }, 400);
    }

    const setClause = entries.map(([column]) => `${quoteIdentifier(column)} = ?`).join(", ");
    const args = [...entries.map(([, value]) => value), id];

    const targetDb = getDatabaseClient();
    const result = await targetDb.execute({
      sql: `UPDATE ${quoteIdentifier(targetTableName)} SET ${setClause} WHERE id = ?`,
      args,
    });

    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
        id,
        rowsAffected: result.rowsAffected,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

app.delete("/admin/database/databases/:database/tables/:table/rows/:id", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const tableName = c.req.param("table");
  const id = c.req.param("id");

  if (!isValidIdentifier(tableName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid table name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetTableName = await resolveTableName(databaseName, tableName);

    const targetDb = getDatabaseClient();
    const result = await targetDb.execute({
      sql: `DELETE FROM ${quoteIdentifier(targetTableName)} WHERE id = ?`,
      args: [id],
    });

    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        table: tableName,
        id,
        rowsAffected: result.rowsAffected,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 400;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

// Execute SQL Query (Global or specific database)
app.post("/admin/database/query/global", adminAuth, async (c) => {
  const payload = await parseRequestPayload(c);
  const query = String(payload.query || "").trim();

  if (!query) {
    return c.json<ApiResponse>({ success: false, error: "Query is required" }, 400);
  }

  try {
    const result = await db.execute(query);
    return c.json<ApiResponse>({
      success: true,
      data: {
        database: "global",
        rows: result.rows,
        columns: result.columns,
        rowsAffected: result.rowsAffected,
      },
    });
  } catch (error) {
    return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
  }
});

app.post("/admin/database/query/:database", adminAuth, async (c) => {
  const databaseName = c.req.param("database");
  const payload = await parseRequestPayload(c);
  const query = String(payload.query || "").trim();

  if (!query) {
    return c.json<ApiResponse>({ success: false, error: "Query is required" }, 400);
  }

  if (databaseName !== "global" && !isValidDatabaseName(databaseName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid database name" }, 400);
  }

  try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetDb = getDatabaseClient();
    const rewrittenQuery = await rewriteQueryForDatabase(databaseName, query);
    const result = await targetDb.execute(rewrittenQuery);
    return c.json<ApiResponse>({
      success: true,
      data: {
        database: databaseName,
        rows: result.rows,
        columns: result.columns,
        rowsAffected: result.rowsAffected,
      },
    });
  } catch (error) {
    const status = String(error).includes("not found") ? 404 : 500;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
  }
});

// Execute SQL Query
app.post("/admin/database/query", adminAuth, async (c) => {
  const payload = await parseRequestPayload(c);
  const query = String(payload.query || "").trim();
  const databaseName = String(payload.database || "global").trim() || "global";

  if (!query) {
    return c.json<ApiResponse>({ success: false, error: "Query is required" }, 400);
  }

  if (databaseName !== "global" && !isValidDatabaseName(databaseName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid database name" }, 400);
  }

    try {
    if (databaseName !== "global") {
      await ensureDatabaseExists(databaseName);
    }

    const targetDb = getDatabaseClient();
    const rewrittenQuery = await rewriteQueryForDatabase(databaseName, query);
    const result = await targetDb.execute(rewrittenQuery);
        return c.json<ApiResponse>({
            success: true,
            data: {
        database: databaseName,
                rows: result.rows,
                columns: result.columns,
                rowsAffected: result.rowsAffected,
            },
        });
    } catch (error) {
    const status = String(error).includes("not found") ? 404 : 500;
    return c.json<ApiResponse>({ success: false, error: String(error) }, status);
    }
});

async function listAllBuckets(): Promise<S3Bucket[]> {
  const response = await s3.send(new ListBucketsCommand({}));
  return (response.Buckets || []).map((bucket) => ({
    name: bucket.Name || "",
    createdAt: bucket.CreationDate,
  })).filter((bucket) => bucket.name);
}

async function deleteAllObjectsInBucket(bucketName: string): Promise<void> {
  let continuationToken: string | undefined;
  do {
    const response = await s3.send(new ListObjectsV2Command({
      Bucket: bucketName,
      ContinuationToken: continuationToken,
    }));

    for (const object of response.Contents || []) {
      if (!object.Key) {
        continue;
      }
      await s3.send(new DeleteObjectCommand({
        Bucket: bucketName,
        Key: object.Key,
      }));
    }

    continuationToken = response.NextContinuationToken;
  } while (continuationToken);
}

async function renameBucket(oldName: string, newName: string): Promise<void> {
  await s3.send(new CreateBucketCommand({ Bucket: newName }));

  let continuationToken: string | undefined;
  do {
    const response = await s3.send(new ListObjectsV2Command({
      Bucket: oldName,
      ContinuationToken: continuationToken,
    }));

    for (const object of response.Contents || []) {
      if (!object.Key) {
        continue;
      }

      const encodedKey = encodeURIComponent(object.Key).replaceAll("%2F", "/");
      await s3.send(new CopyObjectCommand({
        Bucket: newName,
        Key: object.Key,
        CopySource: `${oldName}/${encodedKey}`,
      }));

      await s3.send(new DeleteObjectCommand({
        Bucket: oldName,
        Key: object.Key,
      }));
    }

    continuationToken = response.NextContinuationToken;
  } while (continuationToken);

  await s3.send(new DeleteBucketCommand({ Bucket: oldName }));
}

// S3 Browser
app.get("/admin/s3", adminAuth, async (c) => {
  let selectedBucket = c.req.query("bucket") || config.s3DefaultBucket;

  try {
    const buckets = await listAllBuckets();
    if (buckets.length > 0 && !buckets.some((bucket) => bucket.name === selectedBucket)) {
      selectedBucket = buckets[0].name;
    }

    let objects: S3Object[] = [];
    if (selectedBucket) {
      const response = await s3.send(new ListObjectsV2Command({ Bucket: selectedBucket }));
      objects = (response.Contents || []).map((obj) => ({
        key: obj.Key || "",
        size: obj.Size || 0,
        lastModified: obj.LastModified,
      }));
    }

    return c.html(getS3BrowserPage(buckets, selectedBucket, objects));
  } catch (error) {
    const buckets = await listAllBuckets().catch(() => []);
    return c.html(getS3BrowserPage(buckets, selectedBucket, [], String(error)));
  }
});

// Create S3 Bucket
app.post("/admin/s3/buckets", adminAuth, async (c) => {
  const body = await c.req.parseBody();
  const bucketName = String(body.bucketName || "").trim().toLowerCase();

  if (!isValidBucketName(bucketName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid bucket name" }, 400);
  }

  try {
    await s3.send(new CreateBucketCommand({ Bucket: bucketName }));
    return c.json<ApiResponse>({ success: true, data: { bucketName } });
  } catch (error) {
    return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
  }
});

// Rename S3 Bucket
app.put("/admin/s3/buckets/:name", adminAuth, async (c) => {
  const oldName = c.req.param("name");
  const body = await c.req.parseBody();
  const newName = String(body.newName || "").trim().toLowerCase();

  if (!isValidBucketName(oldName) || !isValidBucketName(newName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid bucket name" }, 400);
  }

  if (oldName === newName) {
    return c.json<ApiResponse>({ success: true, data: { bucketName: oldName } });
  }

  try {
    await renameBucket(oldName, newName);
    return c.json<ApiResponse>({ success: true, data: { bucketName: newName } });
  } catch (error) {
    return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
  }
});

// Delete S3 Bucket
app.delete("/admin/s3/buckets/:name", adminAuth, async (c) => {
  const bucketName = c.req.param("name");

  if (!isValidBucketName(bucketName)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid bucket name" }, 400);
  }

  try {
    await deleteAllObjectsInBucket(bucketName);
    await s3.send(new DeleteBucketCommand({ Bucket: bucketName }));
    return c.json<ApiResponse>({ success: true });
  } catch (error) {
    return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
  }
});

// Delete S3 Object
app.delete("/admin/s3/object/:key", adminAuth, async (c) => {
  const key = c.req.param("key");
  const bucket = (c.req.query("bucket") || config.s3DefaultBucket).trim();

  if (!isValidBucketName(bucket)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid bucket name" }, 400);
  }

  try {
    await s3.send(new DeleteObjectCommand({
      Bucket: bucket,
      Key: key,
    }));
    return c.json<ApiResponse>({ success: true });
  } catch (error) {
    return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
  }
});

// Upload S3 Object
app.post("/admin/s3/object", adminAuth, async (c) => {
  const body = await c.req.parseBody();
  const bucket = String(body.bucket || config.s3DefaultBucket).trim();
  const file = body.file as File | undefined;
  const providedKey = String(body.key || "").trim();

  if (!isValidBucketName(bucket)) {
    return c.json<ApiResponse>({ success: false, error: "Invalid bucket name" }, 400);
  }

  if (!file) {
    return c.json<ApiResponse>({ success: false, error: "File is required" }, 400);
  }

  const key = providedKey || file.name;
  if (!key) {
    return c.json<ApiResponse>({ success: false, error: "Object key is required" }, 400);
  }

  try {
    await s3.send(new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      Body: new Uint8Array(await file.arrayBuffer()),
      ContentType: file.type || "application/octet-stream",
    }));

    return c.json<ApiResponse>({
      success: true,
      data: {
        bucket,
        key,
        size: file.size,
      },
    });
  } catch (error) {
    return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
  }
});

// ============================================================================
// GIT SYNC WEBHOOK
// ============================================================================

app.post("/webhook/git", async (c) => {
    try {
        const rawBody = await c.req.text();
        const webhookSecret = Deno.env.get("GIT_WEBHOOK_SECRET") || "";
        if (webhookSecret) {
            const sig = c.req.header("x-hub-signature-256");
            if (!verifyGitWebhookSignature(rawBody, sig, webhookSecret)) {
                auditLogger.record({ actor: "webhook", action: "git.pull", resource: "/webhook/git", status: "denied", detail: "Invalid HMAC signature" });
                return c.json<ApiResponse>({ success: false, error: "Invalid webhook signature" }, 401);
            }
        }
        const payload = JSON.parse(rawBody || "{}");
        const repoUrl = payload.repository?.clone_url || payload.repository?.url;

        if (!repoUrl) {
            return c.json<ApiResponse>({ success: false, error: "No repository URL found" }, 400);
        }

        // Execute git pull
        const process = new Deno.Command("git", {
            args: ["pull"],
            cwd: "./",
        });

        const { code, stdout, stderr } = await process.output();

        const output = new TextDecoder().decode(stdout);
        const error = new TextDecoder().decode(stderr);

        return c.json<ApiResponse>({
            success: code === 0,
            data: { output, error, repoUrl },
        });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
    }
});

// ============================================================================
// WORKER EXECUTION (api.domain.tld/run/:func)
// ============================================================================

app.all("/run/:func", async (c) => {
    const subdomain = c.get("subdomain");

  if (!isLocalhostMode && subdomain !== "api") {
        return c.json<ApiResponse>({ success: false, error: "Access workers via api.domain.tld" }, 400);
    }

    const funcName = c.req.param("func");

    if (!isValidName(funcName)) {
        return c.json<ApiResponse>({ success: false, error: "Invalid function name" }, 400);
    }

    const startTime = Date.now();

    try {
        // Dynamic import with cache-busting
        const timestamp = Date.now();
        const workerPath = `./functions/${funcName}.ts`;

        if (!await exists(workerPath)) {
            return c.json<ApiResponse>({ success: false, error: "Worker not found" }, 404);
        }

        // Import with cache busting
        const module = await import(`${workerPath}?t=${timestamp}`);
        const handler = module.default;

        if (typeof handler !== "function") {
            throw new Error("Worker must export a default function");
        }

        // Get request params
        const params = c.req.method === "GET"
            ? Object.fromEntries(new URL(c.req.url).searchParams)
            : await c.req.json().catch(() => ({}));

        // Execute worker with service injection
        const result = await handler(services, params);

        const duration = Date.now() - startTime;

        // Log execution
        await logExecution(funcName, {
            timestamp: new Date().toISOString(),
            status: "success",
            duration,
        });
        telemetryStore.record({ method: c.req.method, path: `/run/${funcName}`, status: 200, durationMs: duration, workerName: funcName });

        return c.json<ApiResponse>({
            success: true,
            data: result,
            timestamp: Date.now(),
        });
    } catch (error) {
        const duration = Date.now() - startTime;
        const errorMessage = String(error);

        // Log error
        await logExecution(funcName, {
            timestamp: new Date().toISOString(),
            status: "error",
            duration,
            error: errorMessage,
        });
        telemetryStore.record({ method: c.req.method, path: `/run/${funcName}`, status: 500, durationMs: duration, workerName: funcName, error: errorMessage });

        return c.json<ApiResponse>({
            success: false,
            error: errorMessage,
            timestamp: Date.now(),
        }, 500);
    }
});

// ============================================================================
// PAGES HOSTING (*.domain.tld)
// ============================================================================

async function serveProjectFile(c: Context, projectName: string, requestPath: string) {
  if (!isValidName(projectName)) {
    return c.text("Invalid project name", 400);
  }

  const normalizedPath = requestPath === "/" ? "/index.html" : requestPath;
  const filePath = join("./storage/pages", projectName, normalizedPath);

  try {
    if (!await exists(filePath)) {
      const indexPath = join(filePath, "index.html");
      if (await exists(indexPath)) {
        const content = await Deno.readFile(indexPath);
        return c.body(content, 200, { "Content-Type": "text/html" });
      }
      return c.notFound();
    }

    const stat = await Deno.stat(filePath);
    if (stat.isDirectory) {
      const indexPath = join(filePath, "index.html");
      if (await exists(indexPath)) {
        const content = await Deno.readFile(indexPath);
        return c.body(content, 200, { "Content-Type": "text/html" });
      }
      return c.text("Directory listing not allowed", 403);
    }

    const content = await Deno.readFile(filePath);
    const ext = extname(filePath);
    const mimeType = getMimeType(ext);

    return c.body(content, 200, { "Content-Type": mimeType });
  } catch (error) {
    console.error("Error serving file:", error);
    return c.notFound();
  }
}

app.get("/pages/:project", async (c) => {
  if (!isLocalhostMode) {
    return c.notFound();
  }

  const projectName = c.req.param("project");
  return await serveProjectFile(c, projectName, "/");
});

app.get("/pages/:project/*", async (c) => {
  if (!isLocalhostMode) {
    return c.notFound();
  }

  const projectName = c.req.param("project");
  const wildcardPath = c.req.param("*") || "";
  const requestPath = `/${wildcardPath}`;
  return await serveProjectFile(c, projectName, requestPath);
});

app.get("/*", async (c) => {
  if (isLocalhostMode) {
    return c.notFound();
  }

    const subdomain = c.get("subdomain");

    // Skip admin and api subdomains
    if (subdomain === "admin" || subdomain === "api" || !subdomain) {
        return c.notFound();
    }

    return await serveProjectFile(c, subdomain, c.req.path);
});

// ============================================================================
// HTML TEMPLATES (Delegated to ./ui/pages.ts)
// ============================================================================

function getLoginPage(error?: string): string {
    return renderLoginPage(error, config.domain === "localhost" ? `localhost:${config.port}` : config.domain);
}

function getWorkerEditorPage(name: string, code: string, logs: string[]): string {
    return renderWorkerEditorPage(name, code, logs, isLocalhostMode, config.domain, config.port);
}

function getPagesManagerPage(projects: PageProject[]): string {
    return renderPagesManagerPage(projects, getProjectBaseUrl);
}

function getDatabaseExplorerPage(): string {
    return renderDatabaseExplorerPage();
}

function getS3BrowserPage(buckets: S3Bucket[], selectedBucket: string, objects: S3Object[], error?: string): string {
    return renderS3BrowserPage(buckets, selectedBucket, objects, error);
}

// ============================================================================
// START SERVER
// ============================================================================

console.log(`🚀 V8Box Server starting on port ${config.port}...`);
console.log(`📦 Services initialized:`);
console.log(`   - LibSQL: ${config.libsqlUrl}`);
console.log(`   - Valkey: ${config.valkeyUrl}`);
console.log(`   - S3: ${config.s3Endpoint}`);
console.log(`     • Default bucket: ${config.s3DefaultBucket}`);
console.log(`     • Projects bucket: ${config.s3ProjectsBucket}`);
console.log(`     • Functions bucket: ${config.s3FunctionsBucket}`);
console.log(`\n🌐 Access points:`);
if (isLocalhostMode) {
  console.log(`   - Admin: http://localhost:${config.port}/admin`);
  console.log(`   - API: http://localhost:${config.port}/run/:func`);
  console.log(`   - Pages: http://localhost:${config.port}/pages/:project`);
} else {
  console.log(`   - Admin: http://admin.${config.domain}:${config.port}`);
  console.log(`   - API: http://api.${config.domain}:${config.port}/run/:func`);
  console.log(`   - Pages: http://*.${config.domain}:${config.port}`);
}
console.log(`\n🔐 Admin password: ${config.adminPassword}\n`);

Deno.serve({ port: config.port }, app.fetch);
