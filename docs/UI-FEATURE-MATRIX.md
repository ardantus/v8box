# V8Box UI Feature Matrix & Endpoint Mapping

| View / Page | URL Route | Existing UI Element / Control | Handler / Action | Backend Endpoint / Method | Current Status | Redesign Strategy |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Login** | `/admin/login` | Password Input | Form submit | `POST /admin/login` | **Active** | Modern enterprise card, password toggle, infrastructure host info, dark/light theme |
| **Login** | `/admin/login` | Error Message | Dynamic alert box | Server-rendered | **Active** | Accessible inline banner with warning icon |
| **Navigation** | Global Shell | Workers Link | Navigation | `GET /admin` | **Active** | Collapsible sidebar item under Compute |
| **Navigation** | Global Shell | Pages Link | Navigation | `GET /admin/pages` | **Active** | Sidebar item under Compute |
| **Navigation** | Global Shell | Database Link | Navigation | `GET /admin/database` | **Active** | Sidebar item under Storage & Databases |
| **Navigation** | Global Shell | S3 Browser Link | Navigation | `GET /admin/s3` | **Active** | Sidebar item under Storage & Databases |
| **Navigation** | Global Shell | Logout Link | Navigation | `GET /admin/logout` | **Active** | User profile dropdown / header action |
| **Overview** | `/admin/overview` | Quick Stats & Health | Metrics & status cards | `GET /admin/overview` | **Active** | Clean KPI counters using real data; empty states when unconfigured |
| **Workers** | `/admin` | Worker Table | Render list | Server-rendered | **Active** | High-density data grid with endpoint badge, size, and action dropdown |
| **Workers** | `/admin` | `+ New Worker` | Link button | `GET /admin/worker/new.ts` | **Active** | Primary button in top header/toolbar |
| **Workers** | `/admin` | Edit Button | Link | `GET /admin/worker/:name` | **Active** | Action column link |
| **Workers** | `/admin` | Delete Button | `deleteWorker(name)` | `DELETE /admin/worker/:name` | **Active** | Confirmation modal with destructive styling |
| **Worker Editor**| `/admin/worker/:name` | Code Textarea | Edit code | DOM `#code` | **Active** | Code editor presentation with line numbers, monospace type, copy button |
| **Worker Editor**| `/admin/worker/:name` | Save Button | `saveCode()` | `POST /admin/worker/:name` | **Active** | Primary action with toast feedback |
| **Worker Editor**| `/admin/worker/:name` | Test Run Button | `testWorker()` | Opens `/run/:func` | **Active** | Secondary action with URL preview |
| **Worker Editor**| `/admin/worker/:name` | Logs Viewer | Display last 50 logs | Server-rendered | **Active** | Filterable monospace log panel with timestamp |
| **Pages** | `/admin/pages` | Upload ZIP Form | `uploadProject(event)` | `POST /admin/pages/upload` | **Active** | Drag & drop file card with clean progress feedback |
| **Pages** | `/admin/pages` | Project Listing | Table display | Server-rendered | **Active** | Grid with live URL link, file count, and delete trigger |
| **Pages** | `/admin/pages` | Delete Project | `deleteProject(name)` | `DELETE /admin/pages/:name` | **Active** | Confirmation dialog with clear warning |
| **Database** | `/admin/database` | Database Select | `loadDatabases()` | `GET /admin/database/databases` | **Active** | Clean searchable select with refresh |
| **Database** | `/admin/database` | Create Database | `createDatabase()` | `POST /admin/database/databases` | **Active** | Inline modal/input with instant validation |
| **Database** | `/admin/database` | Delete Database | `deleteDatabase()` | `DELETE /admin/database/databases/:db` | **Active** | Destructive action with name confirmation |
| **Database** | `/admin/database` | Table Select | `loadTables()` | `GET /admin/database/databases/:db/tables` | **Active** | Active table switcher with count |
| **Database** | `/admin/database` | Create Table | `createTable()` | `POST /admin/database/databases/:db/tables` | **Active** | Schema designer / JSON definition editor |
| **Database** | `/admin/database` | Delete Table | `deleteTable()` | `DELETE /admin/database/databases/:db/tables/:tbl` | **Active** | Destructive action with modal confirmation |
| **Database** | `/admin/database` | Read Rows | `readRows()` | `GET .../rows?limit=50&order=DESC` | **Active** | Tabular data grid with tabular numerals |
| **Database** | `/admin/database` | Insert Row | `insertRow()` | `POST .../rows` | **Active** | Formatted JSON editor with validation |
| **Database** | `/admin/database` | Search Rows | `searchRows()` | `POST .../rows/search` | **Active** | Filter bar with parameter inputs |
| **Database** | `/admin/database` | Update by Where | `updateRowsByWhere()` | `PUT .../rows` | **Active** | Targeted update with affected count |
| **Database** | `/admin/database` | Delete by Where | `deleteRowsByWhere()` | `DELETE .../rows` | **Active** | Targeted deletion with confirmation |
| **Database** | `/admin/database` | SQL Query Box | `executeQuery()` | `POST /admin/database/query` | **Active** | Professional SQL runner with execution time |
| **S3 Storage** | `/admin/s3` | Bucket Select | `switchBucket()` | `GET /admin/s3?bucket=...` | **Active** | Custom bucket selector |
| **S3 Storage** | `/admin/s3` | Create Bucket | `createBucket()` | `POST /admin/s3/buckets` | **Active** | Bucket creation form |
| **S3 Storage** | `/admin/s3` | Rename Bucket | `renameBucket()` | `PUT /admin/s3/buckets/:name` | **Active** | Rename modal |
| **S3 Storage** | `/admin/s3` | Delete Bucket | `deleteBucket()` | `DELETE /admin/s3/buckets/:name` | **Active** | Destructive deletion with check |
| **S3 Storage** | `/admin/s3` | Upload Object | `uploadObject()` | `POST /admin/s3/object` | **Active** | Clean file upload with custom key support |
| **S3 Storage** | `/admin/s3` | Delete Object | `deleteObject(key)` | `DELETE /admin/s3/object/:key` | **Active** | Quick delete action per row |
| **Catalog** | `/admin/services` | Service Catalog | Navigation | `GET /admin/services` | **Active** | Honest status cards (Available vs Planned) |
| **Cloudflare** | `/admin/cloudflare` | Cloudflare Module | Navigation | `GET /admin/cloudflare` | **Active (Preview)** | Presentation-only preview of future CF integration |
| **Activity** | `/admin/activity` | Log Aggregator | Navigation | `GET /admin/activity` | **Active** | Aggregates real execution logs from `./logs/` |
| **Cron / Queues** | Sidebar | Queues / Cron | Nav Link | N/A | **Planned** | Labeled with `Planned` badge, non-clickable or informational |
