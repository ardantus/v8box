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
import { SecretStore, RouteRegistry, renderCaddyRoutes } from "./core/secrets.ts";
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
import { canAccessControlPlane, tokenAllowsRoute, isAllowedAdminHost, isPathModeHost, isSameOriginMutation } from "./core/access.ts";
import { LiteSql, LiteCache, LiteS3 } from "./core/lite-services.ts";
import { KVStore } from "./core/kv.ts";
import { snapshotPages, installPages, serveStaticPage } from "./core/pages-runtime.ts";
import { BindingRegistry } from "./core/bindings.ts";
import { dataDispatcher, validateDataBinding, owns, dataKinds, executeD1, type ActorEvent } from "./core/binding-bridge.ts";
import { Buffer } from "node:buffer";
import type { BindingDefinition } from "./core/bindings.ts";
import { WorkerdRuntimeManager } from "./core/runtime.ts";
import { DurableObjectStore } from "./core/durable_objects.ts";
import { DurableQueueStore } from "./core/queues.ts";
import { NetworkPolicyEngine, extractClientIp } from "./core/network-policy.ts";
import { AiGatewayService } from "./core/ai-gateway.ts";
import { DurableWorkflowEngine } from "./core/workflows.ts";
import { ScopedCacheStore } from "./core/cache.ts";
import { AnalyticsEngineStore } from "./core/analytics.ts";
import { VectorIndexStore, detectAdvancedCapabilities } from "./core/vector.ts";
import { TamperEvidentAuditLog, encryptBackupPayload, decryptBackupPayload } from "./core/audit-chain.ts";
import { canPerform, type RbacPermission } from "./core/rbac.ts";
import { BuildPipeline } from "./core/build-runner.ts";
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
    renderSecurityCenterPage,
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
    adminPassword: Deno.env.get("ADMIN_PASSWORD") || "",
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
if (!config.adminPassword || (!config.adminPassword.startsWith("scrypt$") &&
    (config.adminPassword.length < 12 || ["admin123", "rootpassword", "your-secure-password"].includes(config.adminPassword)))) {
    throw new Error("Set ADMIN_PASSWORD to a strong password (at least 12 characters) before startup");
}
if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) throw new Error("Invalid PORT");

  function getWorkerBaseUrl(host = ""): string {
    if (isLocalhostMode || isPathModeHost(host, config.domain)) {
      return host ? `http://${host}` : `http://localhost:${config.port}`;
    }
    return `http://api.${config.domain}:${config.port}`;
  }

  function getProjectBaseUrl(projectName: string, host = ""): string {
    if (isLocalhostMode || isPathModeHost(host, config.domain)) {
      const origin = host ? `http://${host}` : `http://localhost:${config.port}`;
      return `${origin}/pages/${projectName}`;
    }
    return `http://${projectName}.${config.domain}:${config.port}`;
  }

// ============================================================================
// SERVICE INITIALIZATION
// ============================================================================

// LibSQL Client
const liteMode = Deno.env.get("V8BOX_PROFILE") === "lite";
const liteKv = liteMode ? new KVStore("./storage/legacy-cache.sqlite") : null;
const db = liteMode ? new LiteSql("./storage/legacy.sqlite") : createClient({
    url: config.libsqlUrl,
    authToken: config.libsqlAuthToken,
});
const DATABASE_META_TABLE = "__v8box_databases";
const TABLE_META_TABLE = "__v8box_tables";

// Valkey (Redis) Client
const cache = liteKv ? new LiteCache(liteKv) : await connect(config.valkeyUrl);

// S3 Client
const s3 = liteMode ? new LiteS3() : new S3Client({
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
const services = { db, cache, s3 } as unknown as ServiceContext;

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
const bindingRegistry = new BindingRegistry();
let previewActive=0;
const kvStore = new KVStore();
const doStore = new DurableObjectStore();
const queueStore = new DurableQueueStore();
const networkPolicyEngine = new NetworkPolicyEngine("./storage/network-policy.json");
const aiGatewayService = new AiGatewayService("./storage/ai-gateway-v2.json", Deno.env.get("V8BOX_MASTER_KEY") || config.adminPassword);
aiGatewayService.migrateFromLegacy(aiGatewayRegistry.list());
const durableWorkflowEngine = new DurableWorkflowEngine("./storage/workflows.sqlite");
const scopedCacheStore = new ScopedCacheStore("./storage/cache.sqlite");
const analyticsEngineStore = new AnalyticsEngineStore("./storage/analytics.sqlite");
const vectorIndexStore = new VectorIndexStore("./storage/vectors.sqlite");
const tamperEvidentAudit = new TamperEvidentAuditLog("./logs/audit-chain.jsonl");
const buildPipeline = new BuildPipeline("./storage/git-repos.json", "./storage/build-jobs.json");
kvStore.importLegacy("./storage/kv-store.json");
doStore.importLegacy("./storage/do-store.json");
queueStore.importLegacy("./storage/queue-store.json");

// Admin authentication middleware (M01: real sessions, rate limiting, bearer tokens)
async function adminAuth(c: Context, next: Next) {
    const host = c.req.header("host") || "";
    if (!isAllowedAdminHost(host, config.domain)) return c.json<ApiResponse>({ success: false, error: "Wrong admin host" }, 403);
    if (!isSameOriginMutation(c.req.method, c.req.header("origin"), host, c.req.header("sec-fetch-site"))) {
        return c.json<ApiResponse>({ success: false, error: "Cross-origin admin mutation denied" }, 403);
    }
    // Only accept forwarded addresses from the configured reverse proxy.
    const clientIp = Deno.env.get("TRUST_PROXY") === "true"
        ? (c.req.header("x-forwarded-for")?.split(",")[0]?.trim() || "local")
        : "local";
    const sessionToken = getCookie(c, "admin_session");
    const authHeader = c.req.header("authorization") || "";

    // 1. Check valid server-side session
    const session = sessionStore.validate(sessionToken);
    if (session) {
        const user = userStore.findByUsername(session.subject);
        if (!user || !user.active) {
            sessionStore.revoke(sessionToken);
            return c.json<ApiResponse>({ success: false, error: "Account inactive or not found" }, 403);
        }
        const isMutation = !["GET", "HEAD", "OPTIONS"].includes(c.req.method);
        const perm: RbacPermission = isMutation
            ? (c.req.path.includes("/security") ? "security:write"
                : c.req.path.includes("/backup") ? "backups:write"
                : c.req.path.includes("/users") ? "users:write"
                : c.req.path.includes("/secrets") ? "secrets:write"
                : c.req.path.includes("/deployments") ? "deployments:write"
                : "workers:write")
            : "projects:read";
        const rbac = canPerform({ userId: user.id, role: user.role as "owner" | "admin" | "developer" | "viewer", active: user.active, projectIds: [user.workspaceId || "default"] }, perm);
        if (!rbac.allowed && !canAccessControlPlane(user.role, user.active)) {
            tamperEvidentAudit.append({ actor: user.username, action: "rbac.deny", resource: c.req.path, outcome: "denied", detail: rbac.reason });
            return c.json<ApiResponse>({ success: false, error: rbac.reason || "Forbidden by RBAC policy" }, 403);
        }
        c.set("actor", session.subject);
        c.set("actorRole", user.role);
        await next();
        return;
    }

    // 2. Check scoped Bearer API token
    if (authHeader.startsWith("Bearer ")) {
        const rawToken = authHeader.slice(7).trim();
        const verified = apiTokenStore.verify(rawToken);
        if (verified) {
            if (!tokenAllowsRoute(verified, c.req.method, c.req.path)) {
                auditLogger.record({ actor: `token:${verified.name}`, action: "auth.scope", resource: c.req.path, status: "denied" });
                return c.json<ApiResponse>({ success: false, error: "Insufficient token scope" }, 403);
            }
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
        const authedUser = userStore.authenticate(username, password);
        if (authedUser && canAccessControlPlane(authedUser.role, authedUser.active)) {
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

// M01: Network Policy & Per-Route Rate Limiter on ALL public traffic (never locks out /admin, /health, /ready on admin host)
app.use("*", async (c, next) => {
  if (Deno.env.get("V8BOX_NETWORK_POLICY_BYPASS") === "true") return next();
  const p = c.req.path;
  const rawHost = (c.req.header("host") || "").toLowerCase().replace(/:\d+$/, "");
  const isAdminOrigin = isAllowedAdminHost(rawHost, config.domain);
  const isControlPlanePath = isAdminOrigin && (p === "/" || p === "/health" || p === "/ready" || p === "/metrics" || p.startsWith("/admin"));
  if (!isControlPlanePath) {
    const trustedEnv = Deno.env.get("V8BOX_TRUSTED_PROXIES");
    const trustedProxies = (trustedEnv !== undefined ? trustedEnv : "127.0.0.1/32,::1/128,172.16.0.0/12,10.0.0.0/8")
      .split(",").map((s) => s.trim()).filter(Boolean);
    const remoteAddr = (c.env as { remoteAddr?: { hostname?: string } } | undefined)?.remoteAddr;
    const peerIp = remoteAddr?.hostname || "127.0.0.1";
    const clientIp = extractClientIp(peerIp, c.req.raw.headers, trustedProxies);
    const workerMatch = p.match(/^\/run\/([^/]+)/);
    const workerName = workerMatch ? workerMatch[1] : undefined;
    const projectId = workerName ? bindingRegistry.getWorkerBindings(workerName)?.projectId : undefined;
    const decision = networkPolicyEngine.evaluate({
      clientIp,
      method: c.req.method,
      path: p,
      host: rawHost,
      projectId,
      worker: workerName,
    });
    if (!decision.allowed) {
      telemetryStore.record({
        type: "worker",
        name: workerName || rawHost || "public",
        status: decision.status || 403,
        durationMs: 0,
        bytes: 0,
        error: decision.reason || "Blocked by network policy",
        projectId,
        clientIp,
      });
      if (decision.retryAfter) c.header("Retry-After", String(decision.retryAfter));
      return c.json<ApiResponse>({ success: false, error: decision.reason || "Blocked by network policy" }, (decision.status || 403) as 403 | 429);
    }
  }
  await next();
});

// Apply subdomain router globally (after network policy evaluation)
app.use("*", subdomainRouter);
// Preview is a separate origin, never the admin origin or a production route.
// Preview UUID is a capability URL; enable only on the private network.
app.use("*", async(c,next)=>{
 const host=(c.req.header("host")||"").toLowerCase().replace(/:\d+$/,"");
 const suffix="."+config.domain.toLowerCase();
 if(!host.startsWith("preview-")||!host.endsWith(suffix))return next();
 if(Deno.env.get("V8BOX_ENABLE_PREVIEWS")!=="true")return c.notFound();
 const id=host.slice(8,-suffix.length);
 if(!/^[a-f0-9-]{36}$/.test(id)||!["GET","HEAD","POST"].includes(c.req.method))return c.notFound();
 try{
   const {record,content}=deploymentStore.readArtifact(id);
   if(record.environment!=="preview"||record.status!=="active")return c.notFound();
   const kind=record.targetType==="worker"?"workers":"pages";
   const name=record.targetName.replace(/\.ts$/,"");
   if(!owns(projectStore,record.projectId,kind,name))return c.notFound();
   let response:Response;
   if(record.targetType==="worker")response=await executeWorker(name,c.req.raw,undefined,{source:new TextDecoder().decode(content),projectId:record.projectId});
   else {
     if(!["GET","HEAD"].includes(c.req.method))return c.notFound();
     if(previewActive>=4)return c.text("Preview busy",503);
     previewActive++;
     const dir=await Deno.makeTempDir();
     try{await installPages(dir+"/site",content);response=serveStaticPage(dir+"/site",c.req.path,c.req.raw,getMimeType);}
     finally{await Deno.remove(dir,{recursive:true});previewActive--;}
   }
   const headers=new Headers(response.headers);headers.delete("set-cookie");headers.set("Cache-Control","no-store");headers.set("Referrer-Policy","no-referrer");headers.set("X-Robots-Tag","noindex, nofollow");headers.set("X-Content-Type-Options","nosniff");
   return new Response(response.body,{status:response.status,headers});
 }catch{return c.notFound();}
});

// ============================================================================
// ADMIN ROUTES
// ============================================================================

// Explicit custom hosts are dispatched before normal /, /health or admin routes.
app.use("*",async(c,next)=>{
 const host=(c.req.header("host")||"").toLowerCase().replace(/:\d+$/,"");
 if(isAllowedAdminHost(host,config.domain)||host===`api.${config.domain}`)return next();
 const custom=routeRegistry.list().some(r=>r.hostname.toLowerCase()===host);
 if(!custom)return next();
 const route=routeRegistry.resolve(host,c.req.path);
 if(!route)return c.notFound();
 if(route.targetType==="worker"){
   const name=route.targetName.replace(/\.ts$/,""), binding=bindingRegistry.getWorkerBindings(name);
   if(["query","upload"].includes(name)||binding?.runtime!=="workerd"||binding.projectId!==route.projectId)return c.notFound();
   return executeWorker(name,c.req.raw);
 }
 if(route.targetType==="pages"&&["GET","HEAD"].includes(c.req.method)&&owns(projectStore,route.projectId,"pages",route.targetName))return serveProjectFile(c,route.targetName,c.req.path);
 return c.notFound();
});
app.get("/health", (c) => c.json({ status: "ok" }));
app.get("/ready", async (c) => {
    const checks = await Promise.allSettled([
        db.execute("SELECT 1"), cache.ping(), s3.send(new ListBucketsCommand({})),
    ]);
    const ready = checks.every(r => r.status === "fulfilled");
    return c.json({ status: ready ? "ready" : "unavailable", profile: liteMode ? "lite" : "standard" }, ready ? 200 : 503);
});
app.get("/", (c) => isPathModeHost(c.req.header("host") || "", config.domain) ? c.redirect("/admin") : c.notFound());
app.get("/admin/login", (c) => isAllowedAdminHost(c.req.header("host") || "", config.domain) ? c.html(getLoginPage()) : c.notFound());
app.post("/admin/login", adminAuth, (c) => c.redirect("/admin"));

app.get("/admin/logout", adminAuth, (c) => {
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
    if (projectId && !projectStore.get(projectId)) return c.json<ApiResponse>({ success: false, error: "Project not found" }, 404);
    const ttlDays = payload.ttlDays ? Number(payload.ttlDays) : undefined;
    if (!name) return c.json<ApiResponse>({ success: false, error: "Token name is required" }, 400);
    const { record, plaintextToken } = apiTokenStore.create({ name, scopes, projectId, ttlDays });
    auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "token.create", resource: record.id, status: "success" });
    return c.json<ApiResponse>({ success: true, data: { id: record.id, prefix: record.prefix, token: plaintextToken, scopes: record.scopes } });
});

app.delete("/admin/api/tokens/:id", adminAuth, (c) => {
    const id = c.req.param("id");
    const purge = c.req.query("purge") === "1" || c.req.query("purge") === "true";
    const ok = purge ? apiTokenStore.delete(id) : apiTokenStore.revoke(id);
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Token not found" }, 404);
    auditLogger.record({ actor: String(c.get("actor") || "admin"), action: purge ? "token.delete" : "token.revoke", resource: id, status: "success" });
    return c.json<ApiResponse>({ success: true });
});

app.get("/admin/api/audit", adminAuth, (c) => {
    const limit = Math.min(Math.max(Number(c.req.query("limit") || "50"), 1), 500);
    return c.json<ApiResponse>({ success: true, data: { events: auditLogger.recent(limit) } });
});

app.delete("/admin/api/audit", adminAuth, (c) => {
    auditLogger.clear();
    return c.json<ApiResponse>({ success: true });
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
        if(!["workers","pages","databases","buckets","kvNamespaces","queues","durableObjects","domains"].includes(kind)||!name||name.length>253)throw Error("Invalid resource");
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
    if (!isPathModeHost(hostname, config.domain) && subdomain !== "admin") {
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
        { name: "Worker Runtime", engine: "Deno V8", endpoint: getWorkerBaseUrl(hostname), status: "Connected" as const },
        { name: "SQL Database", engine: liteMode ? "SQLite (Lite)" : "LibSQL", endpoint: liteMode ? "Local SQLite" : config.libsqlUrl, status: databasesCount !== null ? "Connected" as const : "Not Connected" as const },
        { name: "Object Storage", engine: liteMode ? "Local filesystem (Lite)" : "SeaweedFS S3", endpoint: liteMode ? "Local buckets" : config.s3Endpoint, status: bucketsCount !== null ? "Connected" as const : "Not Connected" as const },
        { name: "Cache", engine: liteMode ? "SQLite (Lite)" : "Valkey", endpoint: liteMode ? "Local SQLite" : config.valkeyUrl, status: "Configured" as const },
        { name: "Gateway", engine: isPathModeHost(hostname, config.domain) ? "Path host" : "Subdomain host", endpoint: isPathModeHost(hostname, config.domain) ? (config.domain === "localhost" ? `http://localhost:${config.port}` : `https://${config.domain}`) : `https://${config.domain}`, status: "Configured" as const },
    ];

    return c.html(renderDashboardOverviewPage({
        workers,
        pagesCount,
        databasesCount,
        bucketsCount,
        recentLogs: recentLogs.slice(-12),
        services: dashboardServices,
        workerBaseUrl: getWorkerBaseUrl(hostname),
        hostname,
    }));
});

// Workers List Page
app.get("/admin/workers", adminAuth, async (c) => {
    const hostname = c.get("hostname") || "";
    const workers: WorkerListItem[] = [];
    const recentTel = telemetryStore.recent(500);
    try {
        await ensureDir("./functions");
        for await (const entry of Deno.readDir("./functions")) {
            if (entry.isFile && entry.name.endsWith(".ts")) {
                const stat = await Deno.stat(`./functions/${entry.name}`);
                const slug = entry.name.replace(/\.ts$/, "");
                const matched = recentTel.filter((t) => t.path.includes(`/run/${slug}`) || t.path.includes(`/fn/${slug}`));
                const wave = Array.from({ length: 8 }, () => 0);
                matched.forEach((m, i) => { wave[i % 8] += 1; });
                workers.push({
                    name: entry.name,
                    size: stat.size,
                    modified: stat.mtime ? stat.mtime.toISOString().slice(0, 16).replace("T", " ") : undefined,
                    hits: matched.length,
                    wave,
                });
            }
        }
    } catch {
        // Directory doesn't exist or empty
    }
    return c.html(renderWorkersListPage(workers, getWorkerBaseUrl(hostname), hostname));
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

app.get("/admin/api/workers/:name/runtime", adminAuth, (c) => {
    const name = c.req.param("name").replace(/\.ts$/, "");
    if (!isValidName(name)) return c.json({ success: false, error: "Invalid name" }, 400);
    return c.json({ success: true, data: bindingRegistry.getWorkerBindings(name) || {
        workerName: name, projectId: "default", runtime: "legacy-deno", compatibilityDate: "2026-01-01", bindings: [], enabled: true, allowEgress: false,
    } });
});
app.put("/admin/api/workers/:name/runtime", adminAuth, async (c) => {
    try {
        const name = c.req.param("name").replace(/\.ts$/, "");
        if (!isValidName(name) || !await exists(`./functions/${name}.ts`)) return c.json({ success: false, error: "Worker not found" }, 404);
        const p = await c.req.json();
        if (!["workerd", "legacy-deno"].includes(p.runtime)) return c.json({ success: false, error: "Invalid runtime" }, 400);
        const projectId = String(p.projectId || "default");
        if (!owns(projectStore,projectId,"workers",name))
            return c.json({ success: false, error: "Worker is not assigned to this project" }, 403);
        const bindings = Array.isArray(p.bindings) ? p.bindings : [];
        if (bindings.length>32 || bindings.some((b: any) => !b || typeof b.name!=="string" || b.name==="__V8BOX_BRIDGE" || !["ENV","SECRETS","DB","R2_BUCKET","KV_NAMESPACE","QUEUE","DURABLE_OBJECT","AI","SERVICE","ASSETS","ANALYTICS","VECTORIZE","CACHE"].includes(b.type) || typeof b.target !== "string"))
            return c.json({ success: false, error: "Invalid or unsupported binding" }, 400);
        for(const b of bindings) if(Object.hasOwn(dataKinds,b.type)) {
          checkData(projectId,b);
          if(b.type==="DURABLE_OBJECT"&&bindingRegistry.list().some(r=>r.workerName!==name&&r.bindings.some(x=>x.type==="DURABLE_OBJECT"&&x.target===b.target)))throw Error("Actor namespace already assigned");
        }
        if(new Set(bindings.filter((b:any)=>b.type==="DURABLE_OBJECT").map((b:any)=>b.target)).size!==bindings.filter((b:any)=>b.type==="DURABLE_OBJECT").length)throw Error("Duplicate actor namespace");
        const queueConsumers = p.queueConsumers ?? bindingRegistry.getWorkerBindings(name)?.queueConsumers ?? [];
        if(!Array.isArray(queueConsumers)||queueConsumers.length>8||queueConsumers.some((q:any)=>typeof q!=="string"))throw Error("Invalid queue consumers");
        for(const q of queueConsumers){checkData(projectId,{name:"QUEUE",type:"QUEUE",target:q});if(bindingRegistry.list().some(r=>r.workerName!==name&&r.enabled&&r.queueConsumers?.includes(q)))throw Error("Queue already has a consumer");}
        if(queueConsumers.length&&p.runtime!=="workerd")throw Error("Queue consumers require Workerd");
        const previewBindings=p.previewBindings??bindingRegistry.getWorkerBindings(name)?.previewBindings??[];
        if(!Array.isArray(previewBindings)||previewBindings.length>32||previewBindings.some((b:any)=>!b||!["ENV","SECRETS"].includes(b.type)||typeof b.name!=="string"||! /^[A-Z_][A-Z0-9_]*$/i.test(b.name)||b.name==="__V8BOX_BRIDGE"||typeof b.target!=="string")||new Set(previewBindings.map((b:any)=>b.name)).size!==previewBindings.length)throw Error("Invalid development bindings");
        const rec = bindingRegistry.setWorkerBindings({
            workerName: name, projectId, runtime: p.runtime, compatibilityDate: String(p.compatibilityDate || "2026-01-01"),
            enabled: p.enabled !== false, allowEgress: p.allowEgress === true, allowWebSocket:p.allowWebSocket===true, bindings, queueConsumers, cronMode:p.cronMode==="scheduled"?"scheduled":"http", previewBindings, routes: [],
        });
        return c.json({ success: true, data: rec });
    } catch (e) { return c.json({ success: false, error: String(e) }, 400); }
});
app.get("/admin/api/workerd/health", adminAuth, async (c) => {
    return c.json<ApiResponse>({ success: true, data: await workerdManager.health() });
});

app.post("/admin/api/cloudflare/config", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    if (!["standalone-local","local-with-cloudflare","cloudflare-native"].includes(String(p.mode || "standalone-local"))) return c.json({success:false,error:"Invalid deployment mode"},400);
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
    if (!res.ok) return c.json<ApiResponse>({ success: false, error: "Cloudflare token verification failed" }, 400);
    if (p.persist === true) {
        if (!Deno.env.get("V8BOX_MASTER_KEY")) return c.json({ success: false, error: "Set V8BOX_MASTER_KEY before storing integration credentials" }, 400);
        secretStore.put("__cloudflare", "production", "API_TOKEN", String(p.token));
        cfManager.configure({ ...cfManager.getSafeConfig(), hasToken: true });
    }
    return c.json<ApiResponse>({ success: true, data: { status: res.status, persisted: p.persist === true } });
});

app.get("/admin/api/cloudflare/inventory/:resource", adminAuth, async (c) => {
    try {
        const resource = c.req.param("resource") as "accounts"|"zones"|"dns";
        const token = secretStore.decryptForRuntime("__cloudflare", "production", "API_TOKEN");
        if (!token) return c.json({ success:false,error:"Verify and save a scoped token first" },400);
        return c.json({ success:true,data:await cfManager.readInventory(resource,token) });
    } catch(e) { return c.json({ success:false,error:String(e) }, 400); }
});
// M18 Interactive APIs
app.post("/admin/api/workflows", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const name = String(p.name || "workflow").trim() || "workflow";
    const action = String(p.action || "demo").trim();
    const target = String(p.target || "").trim();
    const payload = String(p.payload || "").trim();

    let steps: Array<{ name: string; run: (prev: unknown) => Promise<unknown> | unknown }>;

    if (action === "kv") {
        const [nsRaw, keyRaw] = target.includes(":") ? target.split(":", 2) : ["workflows", target || name];
        const ns = nsRaw.trim() || "workflows";
        const key = keyRaw.trim() || name;
        const val = payload || JSON.stringify({ workflow: name, ranAt: new Date().toISOString() });
        steps = [
            { name: "prepare-kv", run: () => ({ namespace: ns, key }) },
            { name: "kv-put", run: () => { kvStore.put(ns, key, val); return { written: true, bytes: val.length }; } },
            { name: "kv-verify", run: () => ({ verifiedValue: kvStore.get(ns, key) }) },
        ];
    } else if (action === "queue") {
        const queueName = target || "default";
        const body = payload || JSON.stringify({ workflow: name, ranAt: new Date().toISOString() });
        steps = [
            { name: "prepare-queue", run: () => ({ queue: queueName }) },
            { name: "queue-enqueue", run: () => { const msg = queueStore.enqueue(queueName, body); return { messageId: msg.id, status: msg.status }; } },
        ];
    } else if (action === "worker") {
        const workerFile = target.endsWith(".ts") ? target : `${target || "hello"}.ts`;
        const workerSlug = workerFile.replace(/\.ts$/, "");
        steps = [
            { name: "check-worker", run: () => {
                const exists = fs.existsSync(path.join(FUNCTIONS_DIR, workerFile));
                if (!exists) throw new Error(`Worker not found: ${workerFile}`);
                return { workerFile, exists: true };
            }},
            { name: "invoke-worker", run: async () => {
                const res = await fetch(`http://127.0.0.1:${PORT}/fn/${encodeURIComponent(workerSlug)}`);
                const text = await res.text();
                return { status: res.status, body: text.slice(0, 500) };
            }},
        ];
    } else {
        steps = [
            { name: "init", run: () => ({ ok: true }) },
            { name: "complete", run: () => ({ timestamp: new Date().toISOString() }) },
        ];
    }

    const run = await workflowEngine.execute(name, steps, { action, target });
    return c.json<ApiResponse>({ success: true, data: { run } }, 201);
});
app.put("/admin/api/workflows/:id", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    const name = String(p.name || "").trim();
    if (!name) return c.json<ApiResponse>({ success: false, error: "Workflow name is required" }, 400);
    const updated = workflowEngine.update(c.req.param("id"), name);
    if (!updated) return c.json<ApiResponse>({ success: false, error: "Workflow run not found" }, 404);
    return c.json<ApiResponse>({ success: true, data: { run: updated } });
});
app.delete("/admin/api/workflows/:id", adminAuth, (c) => {
    const deleted = workflowEngine.delete(c.req.param("id"));
    if (!deleted) return c.json<ApiResponse>({ success: false, error: "Workflow run not found" }, 404);
    return c.json<ApiResponse>({ success: true });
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
                const updated = containerRegistry.update(id, { status: "registered", lastDeployAt: new Date().toISOString(), lastLog: (log || "Git source prepared") + "\nSource prepared only; container runtime not configured." });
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
                        status: "registered",
                        lastDeployAt: new Date().toISOString(),
                        lastLog: `Fetched ${zipUrl} and extracted ${extracted} files to ${repoDir}; container runtime not configured`,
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
        status: "registered",
        lastLog: "Container runner not configured; no image started.",
    });
    return c.json<ApiResponse>({ success: false, error: "Container runner not configured", data: { container: updated } }, 503);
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

app.post("/admin/api/vector/query", adminAuth, async (c) => {
    const p = await parseRequestPayload(c);
    if (!Array.isArray(p.values)) return c.json<ApiResponse>({ success: false, error: "values must be number[]" }, 400);
    const ns = String(p.namespace || "default");
    const topK = Math.max(1, Math.min(50, Number(p.topK || 5)));
    const matches = vectorStore.query(ns, p.values.map(Number), topK);
    return c.json<ApiResponse>({ success: true, data: { namespace: ns, matches } });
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

app.post("/admin/api/browser/:id/run", adminAuth, async (c) => {
    const job = await browserJobRegistry.run(c.req.param("id"));
    if (!job) return c.json<ApiResponse>({ success: false, error: "Job not found" }, 404);
    return c.json<ApiResponse>({ success: true, data: { job } });
});

app.delete("/admin/api/browser/:id", adminAuth, (c) => {
    const ok = browserJobRegistry.delete(c.req.param("id"));
    if (!ok) return c.json<ApiResponse>({ success: false, error: "Job not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});

app.post("/admin/api/cron", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const name = String(p.workerName || "").replace(/\.ts$/, "");
        if (!isValidName(name) || ["query","upload"].includes(name) || !await exists(`./functions/${name}.ts`)) return c.json({ success: false, error: "Worker unavailable for schedule" }, 400);
        const rec = cronRegistry.create(name, String(p.expression || ""));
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
        const projectId=String(p.projectId||"default"), hostname=String(p.hostname||"").toLowerCase(), targetType=String(p.targetType||"worker"), name=String(p.targetName||"").replace(/\.ts$/,"");
        if(isAllowedAdminHost(hostname,config.domain)||hostname===config.domain||hostname===`api.${config.domain}`||hostname.startsWith("preview-"))throw Error("Reserved hostname");
        if(!["worker","pages"].includes(targetType)||!isValidName(name)||!owns(projectStore,projectId,targetType==="worker"?"workers":"pages",name))throw Error("Invalid target or project");
        if(targetType==="worker"&&(!await exists(`./functions/${name}.ts`)||bindingRegistry.getWorkerBindings(name)?.runtime!=="workerd"||["query","upload"].includes(name)))throw Error("Route requires an isolated Worker");
        if(targetType==="pages"&&!await exists(`./storage/pages/${name}`))throw Error("Pages project missing");
        const rec = routeRegistry.add({
            projectId,
            hostname,
            pattern: String(p.pattern || "/*"),
            targetType: (String(p.targetType || "worker") as "worker" | "pages"),
            targetName: name,
            tlsMode: (String(p.tlsMode || "local") as "local" | "caddy-auto" | "caddy-internal" | "cloudflare"),
        });
        return c.json<ApiResponse>({ success: true, data: { route: rec } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.post("/admin/api/secrets", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        if(!["development","staging","production"].includes(String(p.environment||"production")))throw Error("Invalid secret environment");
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

app.get("/admin/api/backups", adminAuth, (c) => c.json({ success: true, data: backupManager.listBackups() }));
app.post("/admin/api/backups", adminAuth, (c) => {
    try {
        const manifest = backupManager.createBackup([
            { label: "functions", dir: "./functions" },
            { label: "storage", dir: "./storage", sqliteSnapshot: true, exclude: ["sessions.json", "api-tokens.json", "ssh", "restore-preview", "backups", "workerd"] },
        ]);
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: "backup.create", resource: manifest.id, status: "success" });
        return c.json({ success: true, data: { manifest, coverage: liteMode ? "local-storage-and-sqlite" : "partial-local-only; remote LibSQL, Valkey and SeaweedFS require independent snapshots", excluded: ["sessions", "API tokens", "SSH key", "master key"] } }, 201);
    } catch(e) { return c.json({ success: false, error: String(e) }, 500); }
});
app.get("/admin/api/backups/:id/verify", adminAuth, (c) => {
    const result = backupManager.verifyBackup(c.req.param("id"));
    return c.json({ success: result.ok, data: result }, result.ok ? 200 : 409);
});
app.post("/admin/api/backups/:id/restore-preview", adminAuth, (c) => {
    try {
        const directory = `./storage/restore-preview/${crypto.randomUUID()}`;
        const result = backupManager.restoreBackup(c.req.param("id"), directory);
        return c.json({ success: true, data: { ...result, directory, appliedToLiveData: false } });
    } catch(e) { return c.json({ success:false,error:String(e) }, 400); }
});
app.delete("/admin/api/backups/:id", adminAuth, (c) => {
    const deleted = backupManager.deleteBackup(c.req.param("id"));
    if (!deleted) return c.json({ success: false, error: "Backup not found" }, 404);
    tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "backup.delete", resource: c.req.param("id"), outcome: "success" });
    return c.json({ success: true });
});
app.post("/admin/api/backups/encrypted", adminAuth, async (c) => {
    try {
        const masterKey = Deno.env.get("V8BOX_BACKUP_KEY") || Deno.env.get("V8BOX_MASTER_KEY") || config.adminPassword;
        const manifest = backupManager.createBackup([
            { label: "functions", dir: "./functions" },
            { label: "storage", dir: "./storage", sqliteSnapshot: true, exclude: ["sessions.json", "api-tokens.json", "ssh", "restore-preview", "backups", "workerd"] },
        ]);
        const backupDir = `./storage/backups/${manifest.id}`;
        const files: Record<string, string> = {};
        for (const entry of manifest.files) {
            const fullPath = `${backupDir}/data/${entry.relPath}`;
            const raw = await Deno.readFile(fullPath);
            files[entry.relPath] = Buffer.from(raw).toString("base64");
        }
        const archive = new Uint8Array(Buffer.from(JSON.stringify({ manifest, files }), "utf8"));
        const encrypted = encryptBackupPayload(archive, masterKey);
        await Deno.writeFile(`${backupDir}/backup.enc`, encrypted);
        // Remove plaintext data/ directory so no unencrypted backup data remains on disk; keep encrypted metadata in manifest.json for listing
        await Deno.remove(`${backupDir}/data`, { recursive: true }).catch(() => {});
        await Deno.writeTextFile(`${backupDir}/manifest.json`, JSON.stringify({ ...manifest, encrypted: true, algorithm: "aes-256-gcm", archiveFile: "backup.enc" }, null, 2));
        tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "backup.encrypted.create", resource: manifest.id, outcome: "success" });
        return c.json<ApiResponse>({ success: true, data: { id: manifest.id, fileCount: manifest.files.length, encrypted: true, algorithm: "aes-256-gcm", fullArchiveEncrypted: true } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 500); }
});
app.post("/admin/api/backups/:id/decrypt-verify", adminAuth, async (c) => {
    try {
        const id = c.req.param("id");
        const masterKey = Deno.env.get("V8BOX_BACKUP_KEY") || Deno.env.get("V8BOX_MASTER_KEY") || config.adminPassword;
        const encBytes = await Deno.readFile(`./storage/backups/${id}/backup.enc`);
        const decrypted = decryptBackupPayload(encBytes, masterKey);
        const parsed = JSON.parse(Buffer.from(decrypted).toString("utf8")) as { manifest: { id: string; files: Array<{ relPath: string; sha256: string }> }; files: Record<string, string> };
        let verifiedFiles = 0;
        for (const f of parsed.manifest.files) {
            const b64 = parsed.files[f.relPath];
            if (!b64) throw new Error(`Missing encrypted file: ${f.relPath}`);
            const hash = crypto.createHash("sha256").update(Buffer.from(b64, "base64")).digest("hex");
            if (hash !== f.sha256) throw new Error(`Checksum mismatch for ${f.relPath}`);
            verifiedFiles++;
        }
        return c.json<ApiResponse>({ success: parsed.manifest.id === id, data: { id: parsed.manifest.id, decrypted: true, verifiedFiles } });
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

// M05: Live Log Streaming (SSE) & M06: Cache & Analytics APIs
app.get("/admin/api/observability/logs/stream", adminAuth, (c) => {
    const source = c.req.query("source") || "all";
    const encoder = new TextEncoder();
    let timer: number | undefined;
    const stream = new ReadableStream({
        start(controller) {
            const send = (event: string, data: unknown) => {
                controller.enqueue(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
            };
            const snapshot = () => {
                const items: Array<{ source: string; timestamp: string; message: string; level: string }> = [];
                if (source === "all" || source === "security") {
                    for (const ev of networkPolicyEngine.listEvents(20)) {
                        items.push({ source: "security", timestamp: ev.timestamp, level: ev.action === "deny" || ev.action === "rate_limited" ? "warn" : "info", message: `[${ev.action}] ${ev.clientIp} ${ev.method} ${ev.path} (${ev.reason})` });
                    }
                }
                if (source === "all" || source === "ai") {
                    for (const u of aiGatewayService.listUsage(undefined, 20)) {
                        items.push({ source: "ai", timestamp: u.timestamp, level: u.status >= 400 ? "error" : "info", message: `[AI ${u.status}] ${u.projectId}/${u.alias} ${u.latencyMs}ms${u.error ? ` ${u.error}` : ""}` });
                    }
                }
                if (source === "all" || source === "audit") {
                    for (const a of tamperEvidentAudit.list(20)) {
                        items.push({ source: "audit", timestamp: a.timestamp, level: a.outcome === "denied" ? "warn" : "info", message: `[AUDIT] ${a.actor} ${a.action} ${a.resource} (${a.outcome})` });
                    }
                }
                items.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
                send("logs", { items: items.slice(0, 50), ts: new Date().toISOString() });
            };
            snapshot();
            timer = setInterval(snapshot, 3000);
        },
        cancel() {
            if (timer !== undefined) clearInterval(timer);
        },
    });
    return new Response(stream, {
        headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache", "Connection": "keep-alive" },
    });
});
app.get("/admin/api/cache/stats", adminAuth, (c) => {
    return c.json<ApiResponse>({ success: true, data: scopedCacheStore.metrics() });
});
app.post("/admin/api/cache/purge", adminAuth, async (c) => {
    const body = await c.req.json();
    const projectId = String(body.projectId || "default");
    const removed = body.tag ? scopedCacheStore.purgeTag(projectId, String(body.tag)) : scopedCacheStore.purgeProject(projectId);
    tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "cache.purge", resource: projectId, outcome: "success" });
    return c.json<ApiResponse>({ success: true, data: { removed } });
});
app.get("/admin/api/analytics/:dataset", adminAuth, (c) => {
    const projectId = c.req.query("projectId") || "default";
    const dataset = c.req.param("dataset");
    const rows = analyticsEngineStore.query(projectId, dataset, Number(c.req.query("limit") || 100));
    return c.json<ApiResponse>({ success: true, data: { dataset, rows } });
});

// Active Platform UI Routes (M02-M17)
app.get("/admin/projects", adminAuth, (c) => c.html(renderProjectsPage(projectStore.list(), c.get("hostname") || "")));
app.get("/admin/cron", adminAuth, (c) => c.html(renderCronPage(cronRegistry.list(), c.get("hostname") || "")));
app.get("/admin/kv", adminAuth, (c) => c.html(renderKvPage(kvStore.listEntries(), c.get("hostname") || "")));
app.post("/admin/api/kv", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        kvStore.put(String(p.namespace || ""), String(p.key || ""), String(p.value ?? ""), { expirationTtl: p.ttlSec ? Number(p.ttlSec) : undefined });
        return c.json<ApiResponse>({ success: true }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});
app.delete("/admin/api/kv/:ns/:key", adminAuth, (c) => {
    kvStore.delete(c.req.param("ns"), c.req.param("key"));
    return c.json<ApiResponse>({ success: true });
});

app.get("/admin/durable-objects", adminAuth, (c) => c.html(renderDurableObjectsPage(doStore.listEntries(), c.get("hostname") || "")));
app.post("/admin/api/durable-objects", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        await doStore.runSerialized(String(p.namespace || ""), String(p.objectId || ""), () => doStore.put(String(p.namespace || ""), String(p.objectId || ""), String(p.key || ""), String(p.value ?? "")));
        return c.json<ApiResponse>({ success: true }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});
app.post("/admin/api/durable-objects/increment", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const ns = String(p.namespace || "").trim();
        const oid = String(p.objectId || "").trim();
        const key = String(p.key || "").trim();
        const delta = Number(p.delta ?? 1);
        const next = await doStore.runSerialized(ns, oid, () => {
            const cur = Number(doStore.get(ns, oid, key) ?? 0);
            const val = Number.isFinite(cur) ? cur + delta : delta;
            doStore.put(ns, oid, key, String(val));
            return val;
        });
        return c.json<ApiResponse>({ success: true, data: { namespace: ns, objectId: oid, key, value: String(next) } });
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});
app.delete("/admin/api/durable-objects/:ns/:oid/:key", adminAuth, (c) => {
    doStore.delete(c.req.param("ns"), c.req.param("oid"), c.req.param("key"));
    return c.json<ApiResponse>({ success: true });
});

app.get("/admin/queues", adminAuth, (c) => c.html(renderQueuesPage(queueStore.listEntries(), c.get("hostname") || "")));
app.post("/admin/api/queues", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const id = queueStore.enqueue(String(p.queue || "default"), p.body ?? "", { maxRetries: p.maxRetries ? Number(p.maxRetries) : undefined, delaySec: p.delaySec ? Number(p.delaySec) : undefined, idempotencyKey: p.idempotencyKey ? String(p.idempotencyKey) : undefined });
        return c.json<ApiResponse>({ success: true, data: { id } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});
app.get("/admin/api/queues", adminAuth, (c) => c.json({ success: true, data: queueStore.listEntries() }));
app.post("/admin/api/queues/:queue/pull", adminAuth, async (c) => {
    try {
        const p = await c.req.json().catch(() => ({}));
        const leaseMs = Number(p.leaseMs ?? 30000);
        if (leaseMs < 1000) throw new Error("Minimum lease is 1 second");
        return c.json({ success: true, data: queueStore.pull(c.req.param("queue"), { batchSize: Number(p.batchSize ?? 10), leaseMs }) });
    } catch(e) { return c.json({ success: false, error: String(e) }, 400); }
});
app.post("/admin/api/queues/:id/ack", adminAuth, async (c) => {
    try {
        const p = await c.req.json();
        if (typeof p.leaseToken !== "string") throw new Error("Lease token required");
        queueStore.ack(c.req.param("id"), p.leaseToken);
        return c.json({ success: true });
    } catch(e) { return c.json({ success: false, error: String(e) }, 409); }
});
app.post("/admin/api/queues/:id/nack", adminAuth, async (c) => {
    try {
        const p = await c.req.json();
        if (typeof p.leaseToken !== "string") throw new Error("Lease token required");
        return c.json({ success: true, data: { status: queueStore.nack(c.req.param("id"), 1000, p.leaseToken) } });
    } catch(e) { return c.json({ success: false, error: String(e) }, 409); }
});
app.delete("/admin/api/queues/:id", adminAuth, (c) => {
    if (!queueStore.delete(c.req.param("id"), true)) return c.json({ success: false, error: "Message not found" }, 404);
    return c.json<ApiResponse>({ success: true });
});
app.get("/admin/api/kv", adminAuth, (c) => c.json({ success: true, data: kvStore.listEntries() }));
app.get("/admin/api/durable-objects", adminAuth, (c) => c.json({ success: true, data: doStore.listEntries() }));
app.get("/admin/api/routes/caddy-config",adminAuth,c=>{try{return c.text(renderCaddyRoutes(routeRegistry.list()),200,{"Content-Disposition":"attachment; filename=v8box-routes.caddy","Cache-Control":"no-store"});}catch{return c.json({success:false,error:"Invalid route configuration"},400);}});
app.get("/admin/routes", adminAuth, (c) => c.html(renderRoutesPage(routeRegistry.list(), c.get("hostname") || "")));
app.get("/admin/tokens", adminAuth, (c) => c.html(renderTokensPage(apiTokenStore.list(), c.get("hostname") || "")));
app.get("/admin/secrets", adminAuth, (c) => c.html(renderSecretsPage(secretStore.listMasked(), c.get("hostname") || "")));
app.get("/admin/audit", adminAuth, (c) => c.html(renderAuditPage(auditLogger.recent(500).reverse(), c.get("hostname") || "")));
app.get("/admin/observability", adminAuth, (c) => {
  const rawRange = c.req.query("range") || "1h";
  const range = (["1h", "24h", "7d", "30d"].includes(rawRange) ? rawRange : "1h") as "1h" | "24h" | "7d" | "30d";
  return c.html(renderObservabilityPage(
    telemetryStore.summarize(),
    telemetryStore.recent(50),
    c.get("hostname") || "",
    {
      timeSeries: telemetryStore.queryTimeSeries({ range }),
      poolMetrics: workerdManager.getPoolMetrics(),
    },
  ));
});

// ============================================================================
// M01-M10 Integrated Control Plane & Data Plane APIs
// ============================================================================
app.get("/admin/api/telemetry/timeseries", adminAuth, (c) => {
  const rawRange = c.req.query("range") || "1h";
  const range = (["1h", "24h", "7d", "30d"].includes(rawRange) ? rawRange : "1h") as "1h" | "24h" | "7d" | "30d";
  return c.json<ApiResponse>({ success: true, data: telemetryStore.queryTimeSeries({ range, projectId: c.req.query("projectId") || undefined, workerName: c.req.query("workerName") || undefined }) });
});
app.get("/admin/api/runtime/pool", adminAuth, (c) => {
  return c.json<ApiResponse>({ success: true, data: { metrics: workerdManager.getPoolMetrics(), recentLogs: workerdManager.getRecentLogs(c.req.query("worker") || undefined, undefined, 50) } });
});
app.get("/admin/api/capabilities", adminAuth, (c) => {
  return c.json<ApiResponse>({ success: true, data: detectAdvancedCapabilities() });
});
app.get("/admin/api/audit/verify", adminAuth, (c) => {
  return c.json<ApiResponse>({ success: true, data: tamperEvidentAudit.verify() });
});

// M01: Network Policy, Rate Limiting & Security Center API
app.get("/admin/security", adminAuth, (c) => {
  return c.html(renderSecurityCenterPage(
    networkPolicyEngine.getSummary(),
    networkPolicyEngine.listRules(),
    networkPolicyEngine.listRateLimits(),
    networkPolicyEngine.listEvents(100),
    c.get("hostname") || "",
  ));
});
app.get("/admin/api/security/summary", adminAuth, (c) => {
  return c.json<ApiResponse>({ success: true, data: networkPolicyEngine.getSummary() });
});
app.get("/admin/api/security/rules", adminAuth, (c) => c.json<ApiResponse>({ success: true, data: { rules: networkPolicyEngine.listRules() } }));
app.post("/admin/api/security/rules", adminAuth, async (c) => {
  try {
    const body = await c.req.json();
    const rule = networkPolicyEngine.addRule({
      priority: Number(body.priority ?? 100),
      action: body.action || "deny",
      cidr: body.cidr ? String(body.cidr).trim() : undefined,
      host: body.host ? String(body.host).trim() : undefined,
      pathPrefix: body.pathPrefix ? String(body.pathPrefix).trim() : undefined,
      method: body.method ? String(body.method).trim() : undefined,
      projectId: body.projectId ? String(body.projectId).trim() : undefined,
      reason: String(body.reason || "Operator rule"),
      expiresAt: body.expiresAt ? String(body.expiresAt).trim() : undefined,
    });
    tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "security.rule.add", resource: rule.id, outcome: "success" });
    return c.json<ApiResponse>({ success: true, data: { rule } }, 201);
  } catch (err) {
    return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 400);
  }
});
app.delete("/admin/api/security/rules/:id", adminAuth, (c) => {
  const ok = networkPolicyEngine.removeRule(c.req.param("id"));
  tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "security.rule.delete", resource: c.req.param("id"), outcome: ok ? "success" : "denied" });
  return c.json<ApiResponse>({ success: ok }, ok ? 200 : 404);
});
app.post("/admin/api/security/rules/rollback", adminAuth, (c) => {
  const ok = networkPolicyEngine.rollbackRules();
  tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "security.rule.rollback", resource: "rules", outcome: ok ? "success" : "denied" });
  return c.json<ApiResponse>({ success: ok });
});
app.get("/admin/api/security/rate-limits", adminAuth, (c) => {
  return c.json<ApiResponse>({ success: true, data: { rateLimits: networkPolicyEngine.listRateLimits() } });
});
app.post("/admin/api/security/rate-limits", adminAuth, async (c) => {
  try {
    const body = await c.req.json();
    const rl = networkPolicyEngine.addRateLimit({
      pathPrefix: String(body.pathPrefix || "/run/"),
      limit: Number(body.limit || 60),
      windowMs: Number(body.windowMs || 60_000),
      projectId: body.projectId ? String(body.projectId).trim() : undefined,
      host: body.host ? String(body.host).trim() : undefined,
      worker: body.worker ? String(body.worker).trim() : undefined,
    });
    tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "security.ratelimit.add", resource: rl.id, outcome: "success" });
    return c.json<ApiResponse>({ success: true, data: { rateLimit: rl } }, 201);
  } catch (err) {
    return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 400);
  }
});
app.delete("/admin/api/security/rate-limits/:id", adminAuth, (c) => {
  const ok = networkPolicyEngine.removeRateLimit(c.req.param("id"));
  tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "security.ratelimit.delete", resource: c.req.param("id"), outcome: ok ? "success" : "denied" });
  return c.json<ApiResponse>({ success: ok }, ok ? 200 : 404);
});
app.get("/admin/api/security/events", adminAuth, (c) => {
  const events = networkPolicyEngine.queryEvents({
    since: c.req.query("since"),
    until: c.req.query("until"),
    host: c.req.query("host"),
    projectId: c.req.query("projectId"),
    action: c.req.query("action"),
    clientIp: c.req.query("clientIp"),
    limit: Number(c.req.query("limit") || 100),
  });
  return c.json<ApiResponse>({ success: true, data: { events } });
});

// M02: Canary Deployment Traffic Split API
app.get("/admin/api/deployments/traffic-split", adminAuth, (c) => {
  const projectId = c.req.query("projectId") || "default";
  const targetName = c.req.query("targetName") || "";
  return c.json<ApiResponse>({ success: true, data: { split: deploymentStore.getTrafficSplit(projectId, targetName) } });
});
app.put("/admin/api/deployments/traffic-split", adminAuth, async (c) => {
  try {
    const body = await c.req.json();
    const split = deploymentStore.setTrafficSplit(body.projectId || "default", body.targetName, body.entries || []);
    tamperEvidentAudit.append({ actor: "admin", action: "deployment.canary.set", resource: `${body.projectId || "default"}:${body.targetName}`, outcome: "success" });
    return c.json<ApiResponse>({ success: true, data: { split } });
  } catch (err) {
    return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 400);
  }
});

// M02: AI Gateway v2 Admin & OpenAI-Compatible Endpoints (project-scoped inference token support)
async function aiInferenceAuth(c: Context, next: Next) {
  const authHeader = c.req.header("authorization") || "";
  if (authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    const rec = apiTokenStore.verify(token);
    if (rec && (rec.scopes.includes("ai:infer") || rec.scopes.includes("admin:*") || rec.scopes.includes("*"))) {
      c.set("actor", `token:${rec.name}`);
      if (rec.projectId) c.set("tokenProjectId", rec.projectId);
      return next();
    }
  }
  return adminAuth(c, next);
}

app.get("/admin/api/ai/v2/providers", adminAuth, (c) => c.json<ApiResponse>({ success: true, data: { providers: aiGatewayService.listProviders() } }));
app.post("/admin/api/ai/v2/providers", adminAuth, async (c) => {
  try {
    const body = await c.req.json();
    const provider = aiGatewayService.upsertProvider(body);
    tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "ai.provider.upsert", resource: provider.id, outcome: "success" });
    return c.json<ApiResponse>({ success: true, data: { provider } }, 201);
  } catch (err) {
    return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 400);
  }
});
app.delete("/admin/api/ai/v2/providers/:id", adminAuth, (c) => {
  const ok = aiGatewayService.deleteProvider(c.req.param("id"));
  tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "ai.provider.delete", resource: c.req.param("id"), outcome: ok ? "success" : "denied" });
  return c.json<ApiResponse>({ success: ok }, ok ? 200 : 404);
});
app.post("/admin/api/ai/v2/providers/:id/rotate-key", adminAuth, async (c) => {
  const body = await c.req.json();
  const ok = aiGatewayService.rotateApiKey(c.req.param("id"), String(body.apiKey || ""));
  tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "ai.provider.rotate_key", resource: c.req.param("id"), outcome: ok ? "success" : "denied" });
  return c.json<ApiResponse>({ success: ok }, ok ? 200 : 400);
});
app.get("/admin/api/ai/v2/providers/:id/health", adminAuth, async (c) => {
  const res = await aiGatewayService.checkHealth(c.req.param("id"));
  return c.json<ApiResponse>({ success: res.ok, data: res }, res.ok ? 200 : 502);
});
app.get("/admin/api/ai/v2/providers/:id/discover", adminAuth, async (c) => {
  const res = await aiGatewayService.discoverModels(c.req.param("id"));
  return c.json<ApiResponse>({ success: res.ok, data: res, error: res.error }, res.ok ? 200 : 502);
});
app.get("/admin/api/ai/v2/models", adminAuth, (c) => c.json<ApiResponse>({ success: true, data: { models: aiGatewayService.listModels() } }));
app.post("/admin/api/ai/v2/models", adminAuth, async (c) => {
  const body = await c.req.json();
  const model = aiGatewayService.upsertModel(body);
  tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "ai.model.upsert", resource: model.alias, outcome: "success" });
  return c.json<ApiResponse>({ success: true, data: { model } }, 201);
});
app.delete("/admin/api/ai/v2/models/:alias", adminAuth, (c) => {
  const ok = aiGatewayService.deleteModel(c.req.param("alias"));
  return c.json<ApiResponse>({ success: ok }, ok ? 200 : 404);
});
app.get("/admin/api/ai/v2/usage", adminAuth, (c) => c.json<ApiResponse>({ success: true, data: { usage: aiGatewayService.listUsage(c.req.query("projectId") || undefined, 100) } }));

app.get("/v1/models", aiInferenceAuth, (c) => {
  const tokenProject = c.get("tokenProjectId") as string | undefined;
  const models = aiGatewayService.listModels().filter((m) => !tokenProject || !m.allowedProjects?.length || m.allowedProjects.includes(tokenProject));
  return c.json({ object: "list", data: models.map((m) => ({ id: m.alias, object: "model", owned_by: m.providerId })) });
});
app.post("/v1/chat/completions", aiInferenceAuth, async (c) => {
  const body = await c.req.json();
  const projectId = (c.get("tokenProjectId") as string | undefined) || body.projectId || "default";
  const res = await aiGatewayService.run(projectId, String(body.model || ""), { messages: body.messages, prompt: body.prompt, stream: body.stream }, { capability: "chat" });
  if (res.ok && body.stream) {
    const payload = typeof res.data === "string" ? res.data : `data: ${JSON.stringify(res.data)}\n\ndata: [DONE]\n\n`;
    return new Response(payload, { status: 200, headers: { "Content-Type": "text/event-stream", "Cache-Control": "no-cache" } });
  }
  return c.json(res.ok ? res.data : { error: { message: res.error } }, res.status as 200 | 400 | 403 | 404 | 502 | 503);
});
app.post("/v1/embeddings", aiInferenceAuth, async (c) => {
  const body = await c.req.json();
  const projectId = (c.get("tokenProjectId") as string | undefined) || body.projectId || "default";
  const res = await aiGatewayService.run(projectId, String(body.model || ""), { input: body.input }, { capability: "embeddings" });
  return c.json(res.ok ? res.data : { error: { message: res.error } }, res.status as 200 | 400 | 403 | 404 | 502 | 503);
});

// M07: Durable Checkpointed Workflows API (full execution + resume + list)
app.get("/admin/api/workflows/durable/runs", adminAuth, (c) => {
  const projectId = c.req.query("projectId") || undefined;
  return c.json<ApiResponse>({ success: true, data: { runs: durableWorkflowEngine.listRuns(projectId) } });
});
app.post("/admin/api/workflows/durable/runs", adminAuth, async (c) => {
  try {
    const body = await c.req.json();
    const projectId = String(body.projectId || "default");
    const run = durableWorkflowEngine.createRun(projectId, String(body.workflowName || "default"), body.input);
    if (Array.isArray(body.steps) && body.steps.length > 0 && body.autoExecute !== false) {
      const completed = await durableWorkflowEngine.executeRun(run.id, async (step, input) => {
        const results: Record<string, unknown> = {};
        for (let idx = 0; idx < body.steps.length; idx++) {
          const s = body.steps[idx] as { name?: string; action?: string; key?: string; value?: unknown; delayMs?: number };
          const stepName = String(s.name || `step-${idx + 1}`);
          if (s.action === "sleep") {
            await step.sleep(stepName, Math.min(Number(s.delayMs || 50), 5000));
            results[stepName] = { sleptMs: Number(s.delayMs || 50) };
          } else {
            results[stepName] = await step.do(stepName, async () => {
              if (s.action === "kv.put" && s.key) {
                kvStore.put(projectId, String(s.key), JSON.stringify(s.value ?? true));
                return { ok: true, key: s.key };
              }
              return { step: stepName, action: s.action || "noop", input };
            });
          }
        }
        return results;
      });
      tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "workflow.durable.execute", resource: run.id, outcome: completed.status === "completed" ? "success" : "denied" });
      return c.json<ApiResponse>({ success: true, data: { run: completed, steps: durableWorkflowEngine.getSteps(run.id) } }, 201);
    }
    return c.json<ApiResponse>({ success: true, data: { run } }, 201);
  } catch (err) {
    return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 400);
  }
});
app.post("/admin/api/workflows/durable/runs/:id/execute", adminAuth, async (c) => {
  try {
    const id = c.req.param("id");
    const body = await c.req.json().catch(() => ({}));
    const steps = Array.isArray(body.steps) ? body.steps : [{ name: "resume-step", action: "noop" }];
    const result = await durableWorkflowEngine.executeRun(id, async (step) => {
      const results: Record<string, unknown> = {};
      for (let idx = 0; idx < steps.length; idx++) {
        const s = steps[idx] as { name?: string; action?: string; delayMs?: number };
        const stepName = String(s.name || `step-${idx + 1}`);
        if (s.action === "sleep") {
          await step.sleep(stepName, Math.min(Number(s.delayMs || 50), 5000));
          results[stepName] = { sleptMs: Number(s.delayMs || 50) };
        } else {
          results[stepName] = await step.do(stepName, () => ({ step: stepName, resumedAt: new Date().toISOString() }));
        }
      }
      return results;
    });
    return c.json<ApiResponse>({ success: true, data: { run: result, steps: durableWorkflowEngine.getSteps(id) } });
  } catch (err) {
    return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 400);
  }
});
app.get("/admin/api/workflows/durable/runs/:id", adminAuth, (c) => {
  const run = durableWorkflowEngine.getRun(c.req.param("id"));
  if (!run) return c.json<ApiResponse>({ success: false, error: "Workflow run not found" }, 404);
  return c.json<ApiResponse>({ success: true, data: { run, steps: durableWorkflowEngine.getSteps(run.id) } });
});
app.post("/admin/api/workflows/durable/runs/:id/cancel", adminAuth, (c) => {
  const ok = durableWorkflowEngine.cancel(c.req.param("id"));
  return c.json<ApiResponse>({ success: ok });
});
app.get("/admin/api/deployments", adminAuth, (c) => c.json({success:true,data:deploymentStore.list()}));
app.get("/admin/deployments", adminAuth, (c) => c.html(renderDeploymentsPage(deploymentStore.list(), c.get("hostname") || "")));

app.post("/admin/api/deployments", adminAuth, async (c) => {
    try {
        const p = await parseRequestPayload(c);
        const targetName = String(p.targetName || "").trim();
        const targetType = (String(p.targetType || "worker") as "worker" | "pages");
        const environment = (String(p.environment || "production") as "preview" | "production");
        if (!["production","preview"].includes(environment)) return c.json({ success: false, error: "Invalid environment" }, 400);
        const projectId=String(p.projectId||"default");
        const name=targetName.replace(/\.ts$/,"");
        if(!owns(projectStore,projectId,targetType==="worker"?"workers":"pages",name))throw Error("Target not assigned to project");
        let content: string | Uint8Array;
        if(environment==="preview" && targetType==="worker" && /^[a-zA-Z0-9_-]+\.ts$/.test(targetName) && typeof p.source==="string") {
            if(Buffer.byteLength(p.source)>1024*1024||bindingRegistry.getWorkerBindings(name)?.runtime!=="workerd")throw Error("Preview requires configured Workerd and source <= 1 MiB");
            content=p.source;
        } else if(environment==="preview" && targetType==="pages" && isValidName(targetName) && typeof p.zipBase64==="string"){
            if(p.zipBase64.length>14*1024*1024)throw Error("Preview ZIP exceeds 10 MiB");
            content=Buffer.from(p.zipBase64,"base64");
            const dir=await Deno.makeTempDir();try{await installPages(dir+"/site",content);}finally{await Deno.remove(dir,{recursive:true});}
        } else if (targetType === "worker" && /^[a-zA-Z0-9_-]+\.ts$/.test(targetName) && await exists(`./functions/${targetName}`))
            content = await Deno.readTextFile(`./functions/${targetName}`);
        else if (targetType === "pages" && isValidName(targetName) && await exists(`./storage/pages/${targetName}`))
            content = await snapshotPages(`./storage/pages/${targetName}`);
        else return c.json({ success: false, error: "Deployment target not found" }, 404);
        const dep = deploymentStore.create({
            projectId,
            targetType,
            targetName,
            content,
            environment,
            creator: String(c.get("actor") || "admin"),
        });
        return c.json<ApiResponse>({ success: true, data: { deployment: dep, previewHost: environment==="preview"?`preview-${dep.id}.${config.domain}`:undefined } }, 201);
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
});

app.post("/admin/api/deployments/:id/promote", adminAuth, async(c)=>activateDeployment(c,true));
app.post("/admin/api/deployments/:id/rollback", adminAuth, async(c)=>activateDeployment(c,false));
app.delete("/admin/api/deployments/:id", adminAuth, (c) => {
    const deleted = deploymentStore.delete(c.req.param("id"));
    if (!deleted) return c.json({ success: false, error: "Deployment not found" }, 404);
    return c.json({ success: true });
});
async function activateDeployment(c:Context,promote:boolean) {
    try {
        const { record, content } = deploymentStore.readArtifact(c.req.param("id"));
        if(promote!== (record.environment==="preview"))throw Error("Use promotion for preview, rollback for production");
        if(!owns(projectStore,record.projectId,record.targetType==="worker"?"workers":"pages",record.targetName.replace(/\.ts$/,"")))throw Error("Target not assigned");
        if (record.targetType === "worker" && /^[a-zA-Z0-9_-]+\.ts$/.test(record.targetName)) {
            const target = `./functions/${record.targetName}`;
            const temp = target + "." + crypto.randomUUID() + ".tmp";
            await Deno.writeFile(temp, content);
            await Deno.rename(temp, target);
        } else if (record.targetType === "pages" && isValidName(record.targetName)) {
            await installPages(`./storage/pages/${record.targetName}`, content);
        } else return c.json({ success: false, error: "Unsupported deployment target" }, 400);
        const dep = deploymentStore.rollback(record.id);
        auditLogger.record({ actor: String(c.get("actor") || "admin"), action: promote?"deployment.promote":"deployment.rollback", resource: `${dep.targetName}:v${dep.version}`, status: "success" });
        return c.json<ApiResponse>({ success: true, data: { deployment: dep } });
    } catch (e) { return c.json<ApiResponse>({ success: false, error: String(e) }, 400); }
}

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

    return c.html(getWorkerEditorPage(name, code, logs, c.req.header("host") || ""));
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
    if (!name.endsWith(".ts") || typeof code !== "string" || code.length > 1024 * 1024) return c.json({ success: false, error: "Invalid Worker source" }, 400);
    if (!deploymentStore.getActive("default", name) && await exists(`./functions/${name}`)) {
        deploymentStore.create({ projectId: "default", targetType: "worker", targetName: name, content: await Deno.readTextFile(`./functions/${name}`) });
    }
    const temp = `./functions/${name}.${crypto.randomUUID()}.tmp`;
    await Deno.writeTextFile(temp, code);
    await Deno.rename(temp, `./functions/${name}`);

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

    return c.html(getPagesManagerPage(projects, c.req.header("host") || ""));
});

// Upload & Auto-Unzip Pages
app.post("/admin/pages/upload", adminAuth, async (c) => {
    const body = await c.req.parseBody();
    const file = body.file as File;
    const projectName = (body.project_name as string) || (file instanceof File ? file.name.replace(/\.zip$/i, "") : "");

    if (!isValidName(projectName)) {
        return c.json<ApiResponse>({ success: false, error: "Invalid project name" }, 400);
    }

    try {
        if (!(file instanceof File) || file.size > 100 * 1024 * 1024) return c.json({ success: false, error: "Invalid or oversized ZIP" }, 400);
        const content = new Uint8Array(await file.arrayBuffer());
        const root = `./storage/pages/${projectName}`;
        if (await exists(root) && !deploymentStore.getActive("default", projectName)) {
            deploymentStore.create({ projectId: "default", targetType: "pages", targetName: projectName, content: await snapshotPages(root) });
        }
        await installPages(root, content);
        deploymentStore.create({ projectId: "default", targetType: "pages", targetName: projectName, content });
        return c.json<ApiResponse>({ success: true, data: { projectName } });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 400);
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
        if (!webhookSecret) return c.json<ApiResponse>({ success: false, error: "Git webhook disabled until GIT_WEBHOOK_SECRET is configured" }, 503);
        const sig = c.req.header("x-hub-signature-256") || c.req.header("x-gitlab-token") || "";
        const deliveryId = c.req.header("x-github-delivery") || c.req.header("x-gitea-delivery") || c.req.header("x-request-id") || undefined;
        const verified = buildPipeline.verifyWebhook(rawBody, sig, webhookSecret, deliveryId);
        if (!verified.ok) {
            const isReplay = (verified.error || "").includes("Duplicate");
            auditLogger.record({ actor: "webhook", action: "git.webhook", resource: "/webhook/git", status: "denied", detail: verified.error });
            tamperEvidentAudit.append({ actor: "webhook", action: "git.webhook", resource: "/webhook/git", outcome: "denied", detail: verified.error });
            return c.json<ApiResponse>({ success: false, error: verified.error || "Invalid webhook signature" }, isReplay ? 409 : 401);
        }
        const payload = JSON.parse(rawBody || "{}");
        const repoUrl = String(payload.repository?.clone_url || payload.repository?.http_url || payload.repository?.url || "").trim();
        const ref = String(payload.ref || "");
        const branch = ref.startsWith("refs/heads/") ? ref.slice("refs/heads/".length) : undefined;
        if (!repoUrl) return c.json<ApiResponse>({ success: false, error: "No repository URL found" }, 400);

        const matching = buildPipeline.listRepos().filter((r) =>
            r.repoUrl.replace(/\.git$/, "") === repoUrl.replace(/\.git$/, "") && (!branch || r.branch === branch)
        );
        if (matching.length === 0) {
            return c.json<ApiResponse>({ success: false, error: "No matching project Git repository configured" }, 404);
        }
        const results = [];
        for (const repo of matching) {
            const { job, deployment } = await buildPipeline.runBuild(repo, deploymentStore, { deliveryId, actor: "git-webhook" });
            tamperEvidentAudit.append({ actor: "git-webhook", action: "git.build", resource: `${repo.projectId}:${repo.targetName}`, outcome: job.status === "ready" ? "success" : "denied", detail: job.id });
            results.push({ repoId: repo.id, jobId: job.id, status: job.status, deploymentId: deployment?.id });
        }
        return c.json<ApiResponse>({ success: true, data: { builds: results } });
    } catch (error) {
        return c.json<ApiResponse>({ success: false, error: String(error) }, 500);
    }
});

// M04: Per-project Git Repository & Isolated Build Pipeline Admin API
app.get("/admin/api/git/repos", adminAuth, (c) => {
    return c.json<ApiResponse>({ success: true, data: { repos: buildPipeline.listRepos(c.req.query("projectId") || undefined) } });
});
app.post("/admin/api/git/repos", adminAuth, async (c) => {
    try {
        const body = await c.req.json();
        const repo = buildPipeline.registerRepo({
            projectId: String(body.projectId || "default"),
            targetType: body.targetType === "pages" ? "pages" : "worker",
            targetName: String(body.targetName || ""),
            repoUrl: String(body.repoUrl || ""),
            branch: String(body.branch || "main"),
            entrypoint: String(body.entrypoint || body.outputPath || "index.ts"),
            webhookSecret: String(body.webhookSecret || Deno.env.get("GIT_WEBHOOK_SECRET") || crypto.randomUUID()),
        });
        tamperEvidentAudit.append({ actor: String(c.get("actor") || "admin"), action: "git.repo.register", resource: repo.id, outcome: "success" });
        return c.json<ApiResponse>({ success: true, data: { repo } }, 201);
    } catch (err) {
        return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 400);
    }
});
app.get("/admin/api/git/builds", adminAuth, (c) => {
    return c.json<ApiResponse>({ success: true, data: { builds: buildPipeline.listJobs(c.req.query("projectId") || undefined) } });
});
app.post("/admin/api/git/repos/:id/build", adminAuth, async (c) => {
    try {
        const repoId = c.req.param("id");
        const repo = buildPipeline.listRepos().find((r) => r.id === repoId);
        if (!repo) return c.json<ApiResponse>({ success: false, error: "Repository not found" }, 404);
        const { job, deployment } = await buildPipeline.runBuild(repo, deploymentStore, { actor: String(c.get("actor") || "admin") });
        return c.json<ApiResponse>({ success: job.status === "ready", data: { job, deploymentId: deployment?.id } }, job.status === "ready" ? 200 : 422);
    } catch (err) {
        return c.json<ApiResponse>({ success: false, error: err instanceof Error ? err.message : String(err) }, 500);
    }
});

// ============================================================================
// WORKER EXECUTION (api.domain.tld/run/:func)
// ============================================================================

app.use("/run/:func", async (c, next) => {
    if (["query", "upload"].includes(c.req.param("func") || "")) return adminAuth(c, next);
    return next();
});
function checkData(projectId:string,b:BindingDefinition) {
  validateDataBinding(projectStore,projectId,b);
  if(b.type==="R2_BUCKET"&&[config.s3DefaultBucket,config.s3ProjectsBucket,config.s3FunctionsBucket].includes(b.target))throw Error("Internal bucket is reserved");
}
app.post("/admin/api/d1/:name/query",adminAuth,async c=>{
 try{const name=c.req.param("name"),p=await c.req.json();if(!owns(projectStore,String(p.projectId||"default"),"databases",name))throw Error("Database not assigned");return c.json({success:true,data:await executeD1(name,p.statements)});}
 catch{return c.json({success:false,error:"D1 query failed"},400);}
});
async function executeWorker(funcName: string, request: Request, event?:unknown, preview?:{source:string,projectId:string}): Promise<Response> {
    if (!isValidName(funcName)) return Response.json({ success: false, error: "Invalid function name" }, { status: 400 });
    const startTime = Date.now();
    const workerPath = `./functions/${funcName}.ts`;
    if (!preview && !await exists(workerPath)) return Response.json({ success: false, error: "Worker not found" }, { status: 404 });
    let response: Response;
    try {
        const binding = bindingRegistry.getWorkerBindings(funcName);
        if (binding && !binding.enabled) return Response.json({ success: false, error: "Worker disabled" }, { status: 503 });
        if (binding?.runtime === "workerd") {
            if(!owns(projectStore,binding.projectId,"workers",funcName)||preview&&preview.projectId!==binding.projectId)throw Error("Worker is not assigned to project");
            const resolved: Record<string, { type: string; value?: string; target?:string }> = {};
            const activeBindings=preview?(binding.previewBindings||[]):binding.bindings;
            for (const b of activeBindings) {
                if (b.type === "ENV") resolved[b.name] = { type: "ENV", value: b.target };
                else if (b.type === "SECRETS") {
                    const secret = secretStore.decryptForRuntime(binding.projectId, preview?"development":"production", b.target);
                    if (secret === null) throw new Error("Required Worker secret unavailable");
                    resolved[b.name] = { type: "SECRETS", value: secret };
                } else if (["AI", "ANALYTICS", "VECTORIZE", "SERVICE", "ASSETS", "CACHE"].includes(b.type)) {
                    resolved[b.name] = { type: b.type, target: b.target };
                } else {checkData(binding.projectId,b);resolved[b.name]={type:b.type,target:b.target};}
            }
            const baseDispatch = activeBindings.some(b=>Object.hasOwn(dataKinds,b.type)) ? dataDispatcher(projectStore,binding.projectId,activeBindings,kvStore,queueStore,s3,{
                    store:doStore,event:(event as ActorEvent)?.kind==="actor"||(event as ActorEvent)?.kind==="alarm"?event as ActorEvent:undefined,
                    invoke:async(b,id,r)=>{
                      if(!r||typeof r.url!=="string"||!["GET","HEAD","POST","PUT","PATCH","DELETE","OPTIONS"].includes(r.method)||typeof r.body==="string"&&r.body.length>1048576||!Array.isArray(r.headers)||r.headers.length>64)throw Error("Invalid actor request");
                      const url=new URL(r.url);if(!["http:","https:"].includes(url.protocol))throw Error("Invalid actor URL");
                      const headers=new Headers(r.headers);for(const h of ["cookie","authorization","host"])headers.delete(h);
                      const actorEvent:ActorEvent={kind:"actor",binding:b.name,className:b.className!,objectId:id,request:{url:url.toString(),method:r.method,headers:[...headers],body:["GET","HEAD"].includes(r.method)?undefined:r.body}};
                      return doStore.runSerialized(b.target,id,async()=>{
                        const response=await executeWorker(funcName,new Request("http://localhost/actor-event",{method:"POST"}),actorEvent);
                        if(response.status>=500)throw Error("Actor execution failed");
                        const body=Buffer.from(await response.arrayBuffer());
                        if(body.length>1024*1024)throw Error("Actor response too large");
                        return {status:response.status,headers:[...response.headers],body:body.toString("base64")};
                      });
                    }
                }) : undefined;
            const needsExtDispatch = activeBindings.some((b) => ["AI", "ANALYTICS", "VECTORIZE", "SERVICE", "ASSETS", "CACHE"].includes(b.type));
            const combinedDispatch = (baseDispatch || needsExtDispatch) ? async (bName: string, op: string, args: unknown[]) => {
                const def = activeBindings.find((x) => x.name === bName);
                if (def?.type === "AI" && op === "run") {
                  const res = await aiGatewayService.run(binding.projectId, String(args[0] || def.target), (args[1] || {}) as { messages?: Array<{ role: string; content: string }>; prompt?: string; input?: string | string[] });
                  if (!res.ok) throw new Error(res.error || "AI inference failed");
                  return res.data;
                }
                if (def?.type === "ANALYTICS" && op === "writeDataPoint") {
                  analyticsEngineStore.writeDataPoint(binding.projectId, def.target, (args[0] || {}) as { blobs?: string[]; doubles?: number[]; indexes?: string[] });
                  return true;
                }
                if (def?.type === "VECTORIZE") {
                  if (op === "upsert") return vectorIndexStore.upsert(binding.projectId, def.target, args[0] as Array<{ id: string; values: number[]; namespace?: string; metadata?: Record<string, string | number | boolean> }>);
                  if (op === "query") return vectorIndexStore.query(binding.projectId, def.target, args[0] as number[], args[1] as { topK?: number; namespace?: string });
                  if (op === "deleteByIds") return vectorIndexStore.deleteByIds(binding.projectId, def.target, args[0] as string[]);
                }
                if (def?.type === "SERVICE" && op === "fetch") {
                  if (!owns(projectStore, binding.projectId, "workers", def.target)) throw new Error("Target service worker not in project");
                  const r = (args[0] || {}) as { url?: string; method?: string; headers?: [string, string][]; body?: string };
                  const targetReq = new Request(r.url || `http://service.internal/${def.target}`, { method: r.method || "GET", headers: r.headers, body: ["GET", "HEAD"].includes((r.method || "GET").toUpperCase()) ? undefined : r.body });
                  const resp = await executeWorker(def.target, targetReq);
                  const buf = Buffer.from(await resp.arrayBuffer());
                  return { status: resp.status, headers: [...resp.headers], body: buf.toString("base64") };
                }
                if (def?.type === "ASSETS" && op === "fetch") {
                  if (!owns(projectStore, binding.projectId, "pages", def.target)) throw new Error("Target assets not in project");
                  const r = (args[0] || {}) as { url?: string; path?: string };
                  const reqPath = r.path || (r.url ? new URL(r.url).pathname : "/");
                  const resp = serveStaticPage(`./storage/pages/${def.target}`, reqPath, new Request(`http://assets.internal${reqPath}`), getMimeType);
                  const buf = Buffer.from(await resp.arrayBuffer());
                  return { status: resp.status, headers: [...resp.headers], body: buf.toString("base64") };
                }
                if (def?.type === "CACHE") {
                  if (op === "put") {
                    const [url, payload] = args as [string, { status?: number; headers?: Record<string, string>; body?: string; ttlSeconds?: number; tags?: string[] }];
                    return scopedCacheStore.put({
                      projectId: binding.projectId,
                      key: url,
                      status: payload.status || 200,
                      headers: payload.headers || {},
                      body: new Uint8Array(Buffer.from(payload.body || "", "utf8")),
                      ttlSeconds: payload.ttlSeconds ?? 60,
                      tags: payload.tags,
                    });
                  }
                  if (op === "match") {
                    const hit = scopedCacheStore.match(binding.projectId, String(args[0] || ""));
                    return hit ? { status: hit.status, headers: hit.headers, body: Buffer.from(hit.body).toString("utf8") } : null;
                  }
                  if (op === "delete") return scopedCacheStore.delete(binding.projectId, String(args[0] || ""));
                }
                if (baseDispatch) return baseDispatch(bName, op, args);
                throw new Error(`Unsupported binding operation: ${bName}.${op}`);
            } : undefined;
            // M03: Resolve active or canary deployment version with affinity
            let resolvedSource = preview?.source;
            let resolvedDeploymentId: string | undefined;
            if (!resolvedSource) {
              const affinityKey = request.headers.get("x-v8box-affinity") || request.headers.get("x-forwarded-for") || crypto.randomUUID();
              const resolvedDep = deploymentStore.resolveDeployment(binding.projectId, funcName, affinityKey)
                || deploymentStore.resolveDeployment(binding.projectId, `${funcName}.ts`, affinityKey);
              if (resolvedDep) {
                try {
                  const art = deploymentStore.readArtifact(resolvedDep.id);
                  resolvedSource = new TextDecoder().decode(art.content);
                  resolvedDeploymentId = resolvedDep.id;
                } catch { /* fallback to filesystem source */ }
              }
            }
            response = await workerdManager.execute({
                workerId: resolvedDeploymentId ? `${funcName}:${resolvedDeploymentId}` : funcName,
                projectId: binding.projectId, name: funcName, entrypointPath: workerPath,
                compatibilityDate: binding.compatibilityDate, bindings: resolved, allowEgress: !preview && binding.allowEgress, allowWebSocket:!preview&&binding.allowWebSocket,
            }, resolvedSource ?? await Deno.readTextFile(workerPath), request, combinedDispatch, event);
            if (resolvedDeploymentId) {
              const h = new Headers(response.headers);
              h.set("X-V8Box-Deployment-Id", resolvedDeploymentId);
              response = new Response(response.body, { status: response.status, headers: h });
            }
        } else {
            if(preview||event)throw Error("Isolated Workerd required");
            // Trusted existing Deno functions only. No claim of isolation on the legacy adapter.
            const module = await import(`${workerPath}?t=${Date.now()}`);
            if (typeof module.default !== "function") throw new Error("Legacy Worker must export a function; configure Workerd for fetch handlers");
            const params = request.method === "GET" ? Object.fromEntries(new URL(request.url).searchParams) : await request.json().catch(() => ({}));
            const result = await module.default(services, params);
            response = Response.json({ success: true, data: result, timestamp: Date.now() });
        }
    } catch {
        response = Response.json({ success: false, error: "Worker execution failed; check runtime configuration" }, { status: 500 });
    }
    const duration = Date.now() - startTime;
    const ok = response.status < 400;
    await logExecution(funcName, { timestamp: new Date().toISOString(), status: ok ? "success" : "error", duration, error: ok ? undefined : `HTTP ${response.status}` });
    telemetryStore.record({ method: request.method, path: `/run/${funcName}`, status: response.status, durationMs: duration, workerName: funcName });
    return response;
}
app.all("/run/:func", async (c) => {
    const subdomain = c.get("subdomain");
    if (!isPathModeHost(c.req.header("host") || "", config.domain) && subdomain !== "api" && !(subdomain === "admin" && ["query", "upload"].includes(c.req.param("func"))))
        return c.json({ success: false, error: "Access workers via api domain" }, 400);
    return executeWorker(c.req.param("func"), c.req.raw);
});

// ============================================================================
// PAGES HOSTING (*.domain.tld)
// ============================================================================

async function serveProjectFile(c: Context, projectName: string, requestPath: string) {
  if (!isValidName(projectName)) return c.text("Invalid project name", 400);
  return serveStaticPage(`./storage/pages/${projectName}`, requestPath, c.req.raw, getMimeType);
}

app.get("/pages/:project", async (c) => {
  if (!isPathModeHost(c.req.header("host") || "", config.domain)) {
    return c.notFound();
  }

  const projectName = c.req.param("project");
  return await serveProjectFile(c, projectName, "/");
});

app.get("/pages/:project/*", async (c) => {
  if (!isPathModeHost(c.req.header("host") || "", config.domain)) {
    return c.notFound();
  }

  const projectName = c.req.param("project");
  const requestPath = c.req.path.slice(("/pages/" + projectName).length) || "/";
  return await serveProjectFile(c, projectName, requestPath);
});

app.all("/*", async (c) => {
  const host = c.req.header("host") || "";
  if (isPathModeHost(host, config.domain) || !host.toLowerCase().replace(/:\d+$/,"").endsWith("."+config.domain.toLowerCase()) || !["GET","HEAD"].includes(c.req.method)) {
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

function getWorkerEditorPage(name: string, code: string, logs: string[], host = ""): string {
    return renderWorkerEditorPage(name, code, logs, isLocalhostMode || isPathModeHost(host, config.domain), config.domain, config.port);
}

function getPagesManagerPage(projects: PageProject[], host = ""): string {
    const recentTel = telemetryStore.recent(500);
    const projectsWithMetrics = projects.map((p) => {
        const matched = recentTel.filter((t) => t.path.includes(`/pages/${p.name}`) || t.path.includes(`/${p.name}/`));
        const wave = Array.from({ length: 8 }, () => 0);
        matched.forEach((_m, i) => { wave[i % 8] += 1; });
        return { ...p, hits: matched.length, wave };
    });
    return renderPagesManagerPage(projectsWithMetrics, (projectName) => getProjectBaseUrl(projectName, host));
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
console.log(`   - Database: ${liteMode ? "local SQLite" : "configured LibSQL"}`);
console.log(`   - Cache: ${liteMode ? "local SQLite" : "configured Valkey"}`);
console.log(`   - Storage: ${liteMode ? "local filesystem" : "configured S3"}`);
console.log(`     • Default bucket: ${config.s3DefaultBucket}`);
console.log(`     • Projects bucket: ${config.s3ProjectsBucket}`);
console.log(`     • Functions bucket: ${config.s3FunctionsBucket}`);
console.log(`\n🌐 Access points:`);
if (isLocalhostMode) {
  console.log(`   - Admin: http://localhost:${config.port}/admin`);
  console.log(`   - API: http://localhost:${config.port}/run/:func`);
  console.log(`   - Pages: http://localhost:${config.port}/pages/:project`);
} else {
  console.log(`   - Admin path: http://${config.domain}:${config.port}/admin`);
  console.log(`   - Admin subdomain: http://admin.${config.domain}:${config.port}`);
  console.log(`   - API path: http://${config.domain}:${config.port}/run/:func`);
  console.log(`   - API subdomain: http://api.${config.domain}:${config.port}/run/:func`);
  console.log(`   - Pages path: http://${config.domain}:${config.port}/pages/:project`);
  console.log(`   - Pages subdomain: http://*.${config.domain}:${config.port}`);
}


if(Deno.env.get("V8BOX_ENABLE_ACTOR_ALARMS")==="true"){
 let busy=false;
 setInterval(async()=>{
  if(busy)return;busy=true;
  try{
   let dispatched=0;
   for(const due of doStore.getDueAlarms()){
    if(dispatched>=20)break;
    const owner=bindingRegistry.list().find(r=>r.enabled&&r.runtime==="workerd"&&r.bindings.some(b=>b.type==="DURABLE_OBJECT"&&b.target===due.namespace));
    const binding=owner?.bindings.find(b=>b.type==="DURABLE_OBJECT"&&b.target===due.namespace);
    if(!owner||!binding)continue;
    try{checkData(owner.projectId,binding);if(!owns(projectStore,owner.projectId,"workers",owner.workerName))continue;}catch{continue;}
    dispatched++;
    await doStore.runSerialized(due.namespace,due.objectId,async()=>{
     if(doStore.getAlarm(due.namespace,due.objectId)!==due.scheduledAt)return;
     const event:ActorEvent={kind:"alarm",binding:binding.name,objectId:due.objectId,className:binding.className!,scheduledTime:due.scheduledAt};
     let ok=false;try{ok=(await executeWorker(owner.workerName,new Request("http://localhost/actor-alarm",{method:"POST"}),event)).ok;}catch{/* retry */}
     if(ok)doStore.clearAlarmIf(due.namespace,due.objectId,due.scheduledAt);
     else if(doStore.getAlarm(due.namespace,due.objectId)===due.scheduledAt)doStore.setAlarm(due.namespace,due.objectId,Date.now()+30000);
    });
   }
  }finally{busy=false;}
 },1000);
}
if(Deno.env.get("V8BOX_ENABLE_QUEUE_CONSUMERS")==="true"){
    let tickRunning=false;
    setInterval(async()=>{
      if(tickRunning)return;tickRunning=true;
      try{for(const binding of bindingRegistry.list()){
        if(!binding.enabled||binding.runtime!=="workerd"||!owns(projectStore,binding.projectId,"workers",binding.workerName))continue;
        for(const queue of binding.queueConsumers||[]){
          try{checkData(binding.projectId,{name:"QUEUE",type:"QUEUE",target:queue});}catch{continue;}
          const messages=queueStore.pull(queue,{batchSize:10,leaseMs:30000});if(!messages.length)continue;
          let decisions:Record<string,string>={};let succeeded=false;
          try{
            const response=await executeWorker(binding.workerName,new Request("http://localhost/queue-event",{method:"POST"}),{kind:"queue",queue,messages:messages.map(m=>({id:m.id,body:m.body,attempts:m.attempts,timestamp:m.createdAt??Date.now()}))});
            if(response.ok){decisions=await response.json();succeeded=true;}
          }catch{/* retry on failure */}
          for(const m of messages)try{if(succeeded&&decisions[m.id]!=="retry")queueStore.ack(m.id,m.leaseToken);else queueStore.nack(m.id,1000,m.leaseToken);}catch{/* expired lease recovers automatically */}
        }
      }}finally{tickRunning=false;}
    },1000);
}
if (Deno.env.get("V8BOX_ENABLE_CRON") === "true") {
    setInterval(() => {
        const now = new Date();
        for (const job of cronRegistry.getDueSchedules(now)) {
            if (!cronRegistry.claim(job.id, now)) continue;
            const name = job.workerName.replace(/\.ts$/, "");
            if (["query", "upload"].includes(name)) { cronRegistry.markResult(job.id, "error"); continue; }
            const runtime=bindingRegistry.getWorkerBindings(name);
            void executeWorker(name, new Request(`http://localhost/run/${name}`, {
                method: "POST", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ scheduledTime: now.toISOString(), cron: job.expression }),
            }), runtime?.runtime==="workerd"&&runtime.cronMode==="scheduled"?{kind:"scheduled",scheduledTime:now.getTime(),cron:job.expression}:undefined).then(r => cronRegistry.markResult(job.id, r.ok ? "success" : "error")).catch(() => cronRegistry.markResult(job.id, "error"));
        }
    }, 5000);
}
Deno.serve({ port: config.port }, (req, info) => app.fetch(req, { remoteAddr: info.remoteAddr }));
