// Dedicated subprocess: a costly SQL query cannot block the control plane.
import { DatabaseSync, constants } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
const file = process.argv[2];
if (!file || !/^[a-zA-Z0-9_-]{1,64}\.sqlite$/.test(path.basename(file))) process.exit(1);
const input = JSON.parse(fs.readFileSync(0, "utf8"));
const db = new DatabaseSync(file, {allowExtension:false, timeout:1000});
db.exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA hard_heap_limit=67108864; PRAGMA max_page_count=262144;");
db.enableDefensive(true);
const denied = new Set([constants.SQLITE_ATTACH, constants.SQLITE_DETACH, constants.SQLITE_PRAGMA, constants.SQLITE_TRANSACTION, constants.SQLITE_SAVEPOINT]);
const authorize = (action:number, a:string|null, b:string|null) =>
  denied.has(action) || (action===constants.SQLITE_FUNCTION && ["load_extension","readfile","writefile","fts3_tokenizer"].includes((b||a||"").toLowerCase())) ? constants.SQLITE_DENY : constants.SQLITE_OK;
function execute(q:any) {
  if (typeof q.sql !== "string" || q.sql.length > 65536 || !Array.isArray(q.params) || q.params.length>100) throw Error("Invalid statement");
  const args=q.params.map((v:any)=>Array.isArray(v)?Uint8Array.from(v):v);
  const start=Date.now(), stmt = db.prepare(q.sql);
  const columns=stmt.columns().map(x=>x.name);
  let results:any[] = [], changes=0, last_row_id=0;
  if(columns.length) { for(const row of stmt.iterate(...args)){if(results.length>=1000) throw Error("Too many rows"); results.push(row);} }
  else { const r=stmt.run(...args); changes=Number(r.changes);last_row_id=Number(r.lastInsertRowid); }
  return { success:true, results, columns, meta:{duration:Date.now()-start, changes,last_row_id} };
}
try {
  if (!Array.isArray(input) || input.length<1 || input.length>50) throw Error("Invalid batch");
  db.exec("BEGIN IMMEDIATE");
  db.setAuthorizer(authorize);
  const results=input.map(execute);
  db.setAuthorizer(null);
  const output=JSON.stringify(results,(_,v)=>v instanceof Uint8Array?Array.from(v):typeof v==="bigint"?Number(v):v);
  if(Buffer.byteLength(output)>4*1024*1024) throw Error("Too much output");
  db.exec("COMMIT");
  process.stdout.write(output);
} catch {
  db.setAuthorizer(null);
  if(db.isTransaction) db.exec("ROLLBACK");
  process.exitCode=1;
} finally { db.close(); }
