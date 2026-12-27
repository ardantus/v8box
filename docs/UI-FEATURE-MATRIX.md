# V8Box UI Feature Matrix

## Active Pages & Endpoint Mapping

| View | Route | Status | Backend Endpoints Used | Preserved DOM IDs / Handlers |
| --- | --- | --- | --- | --- |
| Admin Login | `GET /admin/login` | Available | `POST /admin/login` | `form[action="/admin/login"]`, `input[name="password"]` |
| Logout | `GET /admin/logout` | Available | `GET /admin/logout` | Direct link in global header |
| Dashboard Overview | `GET /admin` | Available | Reads `./functions`, `./storage/pages`, `./logs`, `listDatabaseNames()`, `listAllBuckets()` | Real counts & service status only |
| Workers List | `GET /admin/workers` | Available | `GET /admin/worker/:name`, `DELETE /admin/worker/:name`, `ALL /run/:func` | `deleteWorker(name)` |
| Worker Detail / Editor | `GET /admin/worker/:name` | Available | `POST /admin/worker/:name`, `DELETE /admin/worker/:name`, `ALL /run/:func` | `#code`, `#message`, `saveCode()`, `testWorker()` |
| Pages Manager | `GET /admin/pages` | Available | `POST /admin/pages/upload`, `DELETE /admin/pages/:name`, `GET /pages/:project` | `#projectName`, `#zipFile`, `#uploadMessage`, `uploadProject(event)`, `deleteProject(name)` |
| SQL Database Explorer | `GET /admin/database` | Available | `/admin/database/databases*`, `/admin/database/query*` | `#dbMessage`, `#databaseSelect`, `#newDatabaseName`, `#tableSelect`, `#newTableName`, `#tableColumns`, `#insertRowData`, `#whereClause`, `#whereArgs`, `#updateWhereData`, `#databaseName`, `#sqlQuery`, `#results`, `#resultsContent` |
| Object Storage (S3) | `GET /admin/s3` | Available | `POST /admin/s3/buckets`, `PUT /admin/s3/buckets/:name`, `DELETE /admin/s3/buckets/:name`, `POST /admin/s3/object`, `DELETE /admin/s3/object/:key` | `#bucketSelect`, `#newBucketName`, `#uploadFile`, `#uploadKey`, `switchBucket()`, `createBucket()`, `renameBucket()`, `deleteBucket()`, `deleteObject(key)`, `uploadObject()` |
| Service Catalog | `GET /admin/catalog` | Available (Read-Only) | None (static catalog reflecting real capabilities) | N/A |
| Cloudflare Integration | `GET /admin/cloudflare` | Planned (Read-Only Preview) | None (no tokens, no external calls) | N/A |

## Planned / Future Features (Clearly Marked in UI)

- **Compute:** Cron Triggers, Workflows, Containers, Worker Bindings, Worker Deployments, Worker Environment Variables.
- **Storage & Databases:** KV Storage UI (Valkey is currently injected as `cache` in Workers — marked `Experimental`), Durable Objects, Queues, Vector Database, S3 Versioning / Lifecycle / Replication.
- **Networking:** Custom Domains UI, DNS Management, Cloudflare Tunnel, Load Balancing, SSL/TLS UI.
- **AI & Automation:** AI Gateway, Workers AI, Browser Automation.
- **Security:** Access Management, API Tokens, Secrets, Rate Limiting, Audit Logs.
- **Observability:** Analytics, Metrics, Centralized Logs, System Health.
- **Platform Management:** Deployments History, Backup & Restore, System Settings, Multi-user Management.
