import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { KVStore } from "../core/kv.ts";
import { DurableQueueStore } from "../core/queues.ts";
import { DurableObjectStore } from "../core/durable_objects.ts";
import { canAccessControlPlane, tokenAllowsRoute, isAllowedAdminHost, isPathModeHost, isSameOriginMutation } from "../core/access.ts";
import { CloudflareIntegrationManager } from "../core/cloudflare.ts";
import { CronRegistry, isValidCronExpression } from "../core/cron.ts";
import { WorkerdRuntimeManager } from "../core/runtime.ts";

test("only owner has control-plane access; scoped project token cannot access global routes", () => {
  assert.equal(canAccessControlPlane("developer", true), false);
  assert.equal(canAccessControlPlane("owner", true), true);
  assert.equal(canAccessControlPlane("owner", false), false);
  const t = {scopes:["admin:*"],projectId:"p1"};
  assert.equal(tokenAllowsRoute(t,"GET","/admin/api/projects"),false);
  assert.equal(tokenAllowsRoute(t,"GET","/admin/api/projects/p2"),false);
  assert.equal(tokenAllowsRoute(t,"GET","/admin/api/projects/p1"),true);
  assert.equal(isAllowedAdminHost("app.example.com","example.com"), false);
  assert.equal(isAllowedAdminHost("example.com","example.com"), true);
  assert.equal(isAllowedAdminHost("www.example.com","example.com"), true);
  assert.equal(isAllowedAdminHost("admin.example.com","example.com"), true);
  assert.equal(isPathModeHost("example.com","example.com"), true);
  assert.equal(isPathModeHost("www.example.com","example.com"), true);
  assert.equal(isPathModeHost("admin.example.com","example.com"), false);
  assert.equal(isPathModeHost("site.example.com","example.com"), false);
  assert.equal(isSameOriginMutation("POST","https://other.example.com","admin.example.com","same-site"),false);
});

test("JSON migration is idempotent, preserves old files and doesn't resurrect deleted records", () => {
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"v8-migration-"));
  try {
    const kvFile=path.join(tmp,"kv.json"), doFile=path.join(tmp,"do.json"), qFile=path.join(tmp,"queues.json");
    fs.writeFileSync(kvFile,JSON.stringify([{namespace:"test",key:"k",value:"old",updatedAt:"2026-01-01T00:00:00Z"}]));
    fs.writeFileSync(doFile,JSON.stringify([{namespace:"test",objectId:"o",key:"k",value:"state",updatedAt:"2026-01-01T00:00:00Z"}]));
    fs.writeFileSync(qFile,JSON.stringify([{id:"old-id",queue:"test",body:"job",status:"pending",createdAt:"2026-01-01T00:00:00Z"}]));
    const kv=new KVStore(path.join(tmp,"kv.sqlite")), d=new DurableObjectStore(path.join(tmp,"do.sqlite")), q=new DurableQueueStore(path.join(tmp,"q.sqlite"));
    kv.importLegacy(kvFile); d.importLegacy(doFile); q.importLegacy(qFile);
    assert.equal(kv.get("test","k"),"old");assert.equal(d.get("test","o","k"),"state");assert.equal(q.listEntries()[0].id,"old-id");
    kv.delete("test","k");d.delete("test","o","k");q.delete("old-id");
    kv.importLegacy(kvFile);d.importLegacy(doFile);q.importLegacy(qFile);
    assert.equal(kv.get("test","k"),null);assert.equal(d.get("test","o","k"),undefined);assert.equal(q.listEntries().length,0);
    assert.ok(fs.existsSync(kvFile)&&fs.existsSync(doFile)&&fs.existsSync(qFile));
    kv.close();d.close();q.close();
  } finally {fs.rmSync(tmp,{recursive:true,force:true});}
});

test("cron validates numeric bounds and persists one claim per minute",()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"v8-cron-"));
  try{
    assert.equal(isValidCronExpression("99 * * * *"),false);
    assert.equal(isValidCronExpression("*/0 * * * *"),false);
    const file=path.join(tmp,"cron.json"),r=new CronRegistry(file),t=new Date("2026-12-26T12:00:05Z");
    const job=r.create("hello","* * * * *");assert.equal(r.claim(job.id,t),true);assert.equal(r.claim(job.id,t),false);
    assert.equal(new CronRegistry(file).claim(job.id,new Date("2026-12-26T12:00:35Z")),false);
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

test("Cloudflare inventory is disabled by default and constrains DNS lookup to configured zone; mocked response only",async()=>{
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"v8-cf-"));
  try{
    const m=new CloudflareIntegrationManager(path.join(tmp,"c.json"));
    const mock=async (url:string,init:RequestInit)=>{assert.equal(url,"https://api.cloudflare.com/client/v4/zones/"+"a".repeat(32)+"/dns_records?per_page=100");assert.equal((init.headers as any).Authorization,"Bearer fixture");return Response.json({success:true,result:[{name:"fixture.invalid"}]});};
    await assert.rejects(m.readInventory("dns","fixture",mock as typeof fetch));
    m.configure({enabled:true,mode:"local-with-cloudflare",zoneId:"a".repeat(32)});
    const res=await m.readInventory("dns","fixture",mock as typeof fetch) as any;assert.equal(res.items[0].name,"fixture.invalid");
  }finally{fs.rmSync(tmp,{recursive:true,force:true});}
});

test("actual Workerd process runs TypeScript, denies host environment access and enforces timeout",async()=>{
  const m=new WorkerdRuntimeManager();
  const cfg={workerId:"fixture",name:"fixture",entrypointPath:"fixture.ts",compatibilityDate:"2026-01-01",timeoutMs:5000};
  const r=await m.execute(cfg,'export default {fetch(req: Request) { return new Response(typeof Deno+":"+typeof process) }}',new Request("http://localhost/"));
  assert.equal(r.status,200);assert.equal(await r.text(),"undefined:undefined");
  const timeout=await m.execute({...cfg,timeoutMs:1000},'export default {fetch(){while(true){}}}',new Request("http://localhost/"));
  assert.equal(timeout.status,504);
});
