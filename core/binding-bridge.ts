// Explicit, bounded API compatibility subset over a per-invocation Workerd service.
import { spawn } from "node:child_process";
import { Buffer } from "node:buffer";
import fs from "node:fs";
import path from "node:path";
import { createServer } from "node:http";
import crypto from "node:crypto";
import { GetObjectCommand, PutObjectCommand, DeleteObjectCommand, ListObjectsV2Command } from "../deps.ts";
import type { KVStore } from "./kv.ts";
import type { DurableObjectStore } from "./durable_objects.ts";
import type { DurableQueueStore } from "./queues.ts";
import type { ProjectStore, ResourceKind } from "./projects.ts";
import type { BindingDefinition } from "./bindings.ts";
export const dataKinds: Record<string,ResourceKind> = {DB:"databases",R2_BUCKET:"buckets",KV_NAMESPACE:"kvNamespaces",QUEUE:"queues",DURABLE_OBJECT:"durableObjects"};
export function owns(projects:ProjectStore, projectId:string, kind:ResourceKind, target:string) {
  const assigned=projects.list().filter(p=>p.resources[kind].includes(target) || (kind==="workers"&&p.resources[kind].includes(target+".ts")));
  return projectId==="default" ? assigned.length===0 : assigned.length===1 && assigned[0].id===projectId && assigned[0].status==="active";
}
export function validateDataBinding(projects:ProjectStore, projectId:string, b:BindingDefinition) {
  if(!Object.hasOwn(dataKinds,b.type)) throw Error("Unsupported data binding");
  if(b.type==="R2_BUCKET" ? !/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(b.target) : !/^[a-zA-Z0-9_-]{1,64}$/.test(b.target)) throw Error("Invalid resource name");
  if(b.type==="DURABLE_OBJECT"&&!/^[a-zA-Z_$][a-zA-Z0-9_$]{0,63}$/.test(b.className||""))throw Error("Actor class name required");
  if(b.target==="global"||b.target==="legacy-cache"||!owns(projects,projectId,dataKinds[b.type],b.target)) throw Error("Resource is reserved or belongs to another project");
}
let activeSql=0;
export async function executeD1(target:string, statements:unknown) {
  if(!/^[a-zA-Z0-9_-]{1,64}$/.test(target)||target==="global") throw Error("Invalid database");
  const dir=path.resolve("storage/d1");
  fs.mkdirSync(dir,{recursive:true});
  const file=path.join(dir,target+".sqlite");
  if(fs.existsSync(file)&&fs.lstatSync(file).isSymbolicLink()) throw Error("Unsafe database path");
  if(activeSql>=16)throw Error("D1 concurrency limit");
  activeSql++;
  return await new Promise<any[]>((resolve,reject)=>{
    const child=spawn("node",["--max-old-space-size=64",path.resolve("core/d1-executor.ts"),file],{stdio:["pipe","pipe","ignore"],env:{PATH:process.env.PATH||"/usr/bin:/bin"}});
    const timer=setTimeout(()=>{child.kill("SIGKILL");reject(Error("D1 timeout"));},2500);
    let output="";
    child.stdout.on("data",c=>{output+=c.toString();if(output.length>5*1024*1024)child.kill("SIGKILL");});
    child.on("error",()=>{clearTimeout(timer);reject(Error("D1 unavailable"));});
    child.on("close",code=>{clearTimeout(timer);try{if(code!==0)throw Error();resolve(JSON.parse(output));}catch{reject(Error("D1 statement failed"));}});
    child.stdin.on("error",()=>{});
    child.stdin.end(JSON.stringify(statements));
  }).finally(()=>{activeSql--;});
}
function key(v:any) {if(typeof v!=="string"||!v||Buffer.byteLength(v)>512||v.includes("\0"))throw Error("Invalid key");return v;}
function objectKey(v:any) {const k=key(v);if(k.split("/").some(x=>!x||x==="."||x===".."||x.endsWith(".v8meta.json"))||k.includes("\\"))throw Error("Invalid object key");return k;}
export type ActorEvent={kind:"actor"|"alarm",binding:string,objectId:string,className:string,request?:{url:string,method:string,headers:[string,string][],body?:string},scheduledTime?:number};
export function dataDispatcher(projects:ProjectStore,projectId:string,bindings:BindingDefinition[],kv:KVStore,queues:DurableQueueStore,s3:any,actors?:{store:DurableObjectStore,invoke:(b:BindingDefinition,id:string,request:any)=>Promise<any>,event?:ActorEvent}) {
  const allowed=new Map(bindings.filter(b=>Object.hasOwn(dataKinds,b.type)).map(b=>[b.name,b]));
  return async (name:string,op:string,args:any[])=>{
    const b=allowed.get(name);if(!b)throw Error("Unknown binding");
    validateDataBinding(projects,projectId,b);
    if(!Array.isArray(args))throw Error("Invalid arguments");
    const t=b.target;
    if(b.type==="DURABLE_OBJECT"){
      if(!actors)throw Error("Actor dispatcher unavailable");
      const id=key(args[0]);if(!/^(name:[A-Za-z0-9_-]{1,684}|uuid:[a-f0-9-]{36})$/.test(id))throw Error("Invalid actor ID");
      if(op==="fetch"){if(actors.event)throw Error("Nested actor calls unsupported");return actors.invoke(b,id,args[1]);}
      if(!actors.event||actors.event.binding!==name||actors.event.objectId!==id)throw Error("Actor storage scope denied");
      const store=actors.store;
      if(op==="actorGet"){const value=store.get(t,id,key(args[1]));return {found:value!==undefined,value:value??null};}
      if(op==="actorPut"){if(Buffer.byteLength(JSON.stringify(args[2])||"")>1024*1024)throw Error("State too large");store.put(t,id,key(args[1]),args[2]);return null;}
      if(op==="actorDelete"){const k=key(args[1]),found=store.get(t,id,k)!==undefined;store.delete(t,id,k);return found;}
      if(op==="actorList"){const o=args[1]||{};return store.listState(t,id,typeof o.prefix==="string"?o.prefix:"",Math.min(1000,Math.max(1,Number(o.limit)||100)));}
      if(op==="alarmGet")return store.getAlarm(t,id);
      if(op==="alarmSet"){const n=args[1];if(!Number.isSafeInteger(n)||n<0)throw Error("Invalid alarm");store.setAlarm(t,id,n);return null;}
      if(op==="alarmDelete"){store.clearAlarm(t,id);return null;}
    }
    if(b.type==="DB"&&op==="batch")return executeD1(t,args[0]);
    if(b.type==="KV_NAMESPACE"){
      if(op==="get")return kv.get(t,key(args[0]));
      if(op==="put"){const value=args[1],opts=args[2]||{};if(typeof value!=="string"||Buffer.byteLength(value)>1024*1024)throw Error("Only text values up to 1 MiB supported");const ttl=opts.expirationTtl??(opts.expiration!==undefined?Math.floor(opts.expiration-Date.now()/1000):undefined);if(ttl!==undefined&&(!Number.isInteger(ttl)||ttl<1||ttl>31536000))throw Error("Invalid TTL");kv.put(t,key(args[0]),value,{expirationTtl:ttl,metadata:opts.metadata});return null;}
      if(op==="delete"){kv.delete(t,key(args[0]));return null;}
      if(op==="list"){const opts=args[0]||{}, limit=Math.min(1000,Math.max(1,Number(opts.limit)||100));return kv.listPage(t,typeof opts.prefix==="string"?opts.prefix:"",typeof opts.cursor==="string"?opts.cursor:"",limit);}
    }
    if(b.type==="QUEUE"&&op==="send"){if(Buffer.byteLength(JSON.stringify(args[0])||"")>128*1024)throw Error("Message too large");queues.enqueue(t,args[0],{delaySec:args[1]?.delaySeconds});return null;}
    if(b.type==="R2_BUCKET"){
      if(op==="put"){const k=objectKey(args[0]), body=Buffer.from(args[1],"base64");if(body.length>4*1024*1024)throw Error("Object too large");const r=await s3.send(new PutObjectCommand({Bucket:t,Key:k,Body:body,ContentType:args[2]?.httpMetadata?.contentType,Metadata:args[2]?.customMetadata}));return {key:k,size:body.length,etag:r.ETag||""};}
      if(op==="get"||op==="head"){const k=objectKey(args[0]);try{const r=await s3.send(new GetObjectCommand({Bucket:t,Key:k}));if(Number(r.ContentLength)>4*1024*1024){r.Body?.destroy?.();throw Error("Object too large");}let data=Buffer.alloc(0);if(op==="get"){for await(const chunk of r.Body){data=Buffer.concat([data,Buffer.from(chunk)]);if(data.length>4*1024*1024){r.Body?.destroy?.();throw Error("Object too large");}}}else r.Body?.destroy?.();return {key:k,size:Number(r.ContentLength)||0,etag:r.ETag||"",httpMetadata:{contentType:r.ContentType},customMetadata:r.Metadata,body:data.toString("base64")};}catch(e:any){if(e.name==="NoSuchKey"||e.message==="NoSuchKey"||e.$metadata?.httpStatusCode===404)return null;throw e;}}
      if(op==="delete"){await s3.send(new DeleteObjectCommand({Bucket:t,Key:objectKey(args[0])}));return null;}
      if(op==="list"){const opts=args[0]||{},r=await s3.send(new ListObjectsV2Command({Bucket:t,Prefix:typeof opts.prefix==="string"?opts.prefix:undefined,MaxKeys:Math.min(1000,Math.max(1,Number(opts.limit)||100)),ContinuationToken:opts.cursor}));return {objects:(r.Contents||[]).map((o:any)=>({key:o.Key,size:o.Size,uploaded:o.LastModified})),truncated:!!r.NextContinuationToken,cursor:r.NextContinuationToken};}
    }
    throw Error("Unsupported binding operation");
  };
}
export type DataDispatch=ReturnType<typeof dataDispatcher>;
export async function openBridge(dispatch:DataDispatch) {
  const token=crypto.randomBytes(32).toString("hex");
  let count=0, active=0, closed=false;
  const server=createServer(async(req,res)=>{
    const finish=(status:number,data:any)=>{if(!res.destroyed){const body=JSON.stringify(data),oversized=Buffer.byteLength(body)>6*1024*1024;res.writeHead(oversized?413:status,{"Content-Type":"application/json"});res.end(oversized?JSON.stringify({error:"Binding result too large"}):body);}};
    if(closed||req.method!=="POST"||req.url!=="/"+token){finish(404,{error:"Not found"});return;}
    if(++count>64||active>=4){finish(429,{error:"Binding operation limit"});return;}
    active++;
    try{
      let bytes=0;const chunks:Buffer[]=[];
      for await(const part of req){bytes+=part.length;if(bytes>6*1024*1024){req.destroy();return;}chunks.push(part);}
      const {name,op,args}=JSON.parse(Buffer.concat(chunks).toString());
      if(closed)throw Error();
      const value=await dispatch(name,op,args);
      finish(200,{value});
    }catch{finish(400,{error:"Binding operation failed"});}finally{active--;}
  });
  await new Promise<void>((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
  const address=server.address() as {port:number};
  return {address:"127.0.0.1:"+address.port,token,close(){closed=true;server.closeAllConnections();server.close();}};
}
