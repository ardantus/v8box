// Module generated only for the supported compatibility subset. The service is
// private to this invocation; public request headers cannot dispatch events.
export function wrapperSource(bindings:Record<string,{type:string}>, token:string, event?:unknown) {
const kinds=Object.fromEntries(Object.entries(bindings).filter(([,b])=>!["ENV","SECRETS"].includes(b.type)).map(([k,b])=>[k,b.type]));
return `import app, * as userModule from "./user.mjs";
const kinds=${JSON.stringify(kinds)};
const event=${JSON.stringify(event??null)};
function wrap(nativeEnv){
 const env=Object.assign(Object.create(null),nativeEnv);
 const service=env.__V8BOX_BRIDGE;delete env.__V8BOX_BRIDGE;
 const call=async(name,op,...args)=>{
  const r=await service.fetch("http://binding.internal/${token}",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name,op,args})});
  const j=await r.json();if(!r.ok)throw new Error(j.error||"Binding failed");return j.value;
 };
 const encode=async(v)=>{
  if(typeof v==="string")v=new TextEncoder().encode(v);else if(v instanceof ArrayBuffer)v=new Uint8Array(v);else if(ArrayBuffer.isView(v))v=new Uint8Array(v.buffer,v.byteOffset,v.byteLength);else throw Error("Unsupported R2 body");
  if(v.length>4194304) throw Error("Object too large");
  let s="";for(let i=0;i<v.length;i+=8192)s+=String.fromCharCode(...v.subarray(i,i+8192));return btoa(s);
 };
 for(const [name,type] of Object.entries(kinds)){
  if(type==="DB"){
   const stmt=(sql,params=[])=>({sql,params,bind:(...v)=>stmt(sql,v.map(x=>x instanceof ArrayBuffer?Array.from(new Uint8Array(x)):ArrayBuffer.isView(x)?Array.from(new Uint8Array(x.buffer,x.byteOffset,x.byteLength)):x)),
    all:async()=> (await call(name,"batch",[{sql,params}]))[0],
    run:async()=> (await call(name,"batch",[{sql,params}]))[0],
    first:async(col)=>{const r=(await call(name,"batch",[{sql,params}]))[0].results[0];return r?(col===undefined?r:r[col]??null):null;},
    raw:async(opts)=>{const r=(await call(name,"batch",[{sql,params}]))[0];return [...(opts?.columnNames?[r.columns]:[]),...r.results.map(x=>r.columns.map(k=>x[k]))];}});
   env[name]={prepare:sql=>stmt(sql),batch:xs=>call(name,"batch",xs.map(x=>({sql:x.sql,params:x.params}))),exec:async(sql)=>{const r=(await call(name,"batch",[{sql,params:[]}]))[0];return {count:1,duration:r.meta.duration}}};
  }else if(type==="KV_NAMESPACE")env[name]={
   get:async(key,options)=>{const v=await call(name,"get",key);const type=typeof options==="string"?options:options?.type;if(v===null)return null;if(type==="json")return JSON.parse(v);if(type==="arrayBuffer")return new TextEncoder().encode(v).buffer;if(type&&type!=="text")throw Error("Unsupported KV type");return v;},
   put:(key,value,opts)=>call(name,"put",key,value,opts),delete:key=>call(name,"delete",key),list:opts=>call(name,"list",opts)};
  else if(type==="QUEUE")env[name]={send:(v,opts)=>call(name,"send",v,opts),sendBatch:async(xs)=>{for(const x of xs)await call(name,"send",x.body,x);}};
  else if(type==="DURABLE_OBJECT"){
   const id=s=>Object.freeze({toString:()=>s});
   env[name]={idFromName:s=>{const data=new TextEncoder().encode(s);if(!data.length||data.length>256)throw Error("Invalid actor name");return id("name:"+btoa(String.fromCharCode(...data)).replaceAll("+","-").replaceAll("/","_").replaceAll("=",""));},newUniqueId:()=>id("uuid:"+crypto.randomUUID()),idFromString:s=>id(s),
    get:oid=>({fetch:async(input,init)=>{const req=new Request(input,init);const body=["GET","HEAD"].includes(req.method)?undefined:await req.text();if(body&&body.length>1048576)throw Error("Actor request too large");const r=await call(name,"fetch",oid.toString(),{url:req.url,method:req.method,headers:[...req.headers],body});return new Response([204,205,304].includes(r.status)||req.method==="HEAD"?null:Uint8Array.from(atob(r.body),c=>c.charCodeAt(0)),{status:r.status,headers:r.headers});}})};
  }
  else if(type==="R2_BUCKET")env[name]={put:async(k,v,opts)=>call(name,"put",k,await encode(v),opts),head:k=>call(name,"head",k),
   get:async(k)=>{const r=await call(name,"get",k);if(!r)return null;const b=Uint8Array.from(atob(r.body),c=>c.charCodeAt(0));const {body,...meta}=r;return {...meta,body:new Response(b).body,arrayBuffer:async()=>b.buffer,text:async()=>new TextDecoder().decode(b),json:async()=>JSON.parse(new TextDecoder().decode(b))};},
   delete:k=>call(name,"delete",k),list:opts=>call(name,"list",opts)};
  else if(type==="AI")env[name]={run:(model,input,opts)=>call(name,"run",model,input,opts)};
  else if(type==="SERVICE")env[name]={fetch:async(input,init)=>{const req=new Request(input,init);const body=["GET","HEAD"].includes(req.method)?undefined:await req.text();const r=await call(name,"fetch",{url:req.url,method:req.method,headers:[...req.headers],body});return new Response([204,205,304].includes(r.status)||req.method==="HEAD"?null:Uint8Array.from(atob(r.body),c=>c.charCodeAt(0)),{status:r.status,headers:r.headers});}};
  else if(type==="ASSETS")env[name]={fetch:async(input,init)=>{const req=new Request(input,init);const r=await call(name,"fetch",{url:req.url,method:req.method,headers:[...req.headers]});return new Response([204,205,304].includes(r.status)||req.method==="HEAD"?null:Uint8Array.from(atob(r.body),c=>c.charCodeAt(0)),{status:r.status,headers:r.headers});}};
  else if(type==="ANALYTICS")env[name]={writeDataPoint:(point)=>call(name,"writeDataPoint",point)};
  else if(type==="VECTORIZE")env[name]={upsert:(vectors)=>call(name,"upsert",vectors),query:(vector,opts)=>call(name,"query",vector,opts),deleteByIds:(ids)=>call(name,"deleteByIds",ids)};
  else if(type==="CACHE")env[name]={put:(key,payload)=>call(name,"put",key,payload),match:(key)=>call(name,"match",key),delete:(key)=>call(name,"delete",key)};
 }
 return {env,call};
}
export default {async fetch(req,nativeEnv,ctx){
 const {env,call}=wrap(nativeEnv);
 if(!event)return app.fetch(req,env,ctx);
 const pending=[];const eventCtx={waitUntil(p){pending.push(Promise.resolve(p));},passThroughOnException(){}};
 if(event.kind==="scheduled"){
  if(typeof app.scheduled!=="function")return new Response("Scheduled handler missing",{status:501});
  await app.scheduled({scheduledTime:event.scheduledTime,cron:event.cron,noRetry(){}},env,eventCtx);
  await Promise.all(pending);return new Response(null,{status:204});
 }
 if(event.kind==="actor"||event.kind==="alarm"){
  const Class=userModule[event.className];if(typeof Class!=="function")return new Response("Actor class missing",{status:501});
  const callState=(op,...args)=>call(event.binding,op,event.objectId,...args);
  const state={id:{toString:()=>event.objectId},storage:{
    get:async k=>{const v=await callState("actorGet",k);return v.found?v.value:undefined;},put:(k,v)=>callState("actorPut",k,v),delete:k=>callState("actorDelete",k),list:async opts=>new Map(await callState("actorList",opts)),
    getAlarm:()=>callState("alarmGet"),setAlarm:n=>callState("alarmSet",Number(n)),deleteAlarm:()=>callState("alarmDelete")
  },waitUntil(p){pending.push(Promise.resolve(p));},blockConcurrencyWhile(fn){const p=Promise.resolve().then(fn);pending.push(p);return p;}};
  const actor=new Class(state,env);await Promise.all(pending.splice(0));
  if(event.kind==="alarm"){
   if(typeof actor.alarm!=="function")return new Response("Alarm handler missing",{status:501});
   await actor.alarm();await Promise.all(pending);return new Response(null,{status:204});
  }
  if(typeof actor.fetch!=="function")return new Response("Actor fetch missing",{status:501});
  const r=event.request;const response=await actor.fetch(new Request(r.url,{method:r.method,headers:r.headers,body:r.body}));await Promise.all(pending);return response;
 }
 if(event.kind==="queue"){
  if(typeof app.queue!=="function")return new Response("Queue handler missing",{status:501});
  const decisions={};
  const messages=event.messages.map(m=>({id:m.id,body:m.body,attempts:m.attempts,timestamp:new Date(m.timestamp),ack(){decisions[m.id]="ack"},retry(){decisions[m.id]="retry"}}));
  await app.queue({queue:event.queue,messages,ackAll(){for(const m of messages)m.ack();},retryAll(){for(const m of messages)m.retry();}},env,eventCtx);
  await Promise.all(pending);return Response.json(decisions);
 }
 return new Response("Unsupported event",{status:400});
}};`;
}
