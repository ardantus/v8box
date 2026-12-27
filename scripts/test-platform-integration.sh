#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
pid=""
cleanup() { if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT
if [[ "${V8BOX_CI_STANDARD:-false}" == "true" ]]; then
  [[ "${GITHUB_ACTIONS:-false}" == "true" && -n "${ADMIN_PASSWORD:-}" ]] || { echo "Standard test requires disposable GitHub Actions stack"; exit 1; }
  cd "$root"
  base="http://localhost:8080"
else
cp -R "$root"/{server.ts,deps.ts,types.ts,deno.json,package.json,core,ui,functions} "$tmp/"
ln -s "$root/node_modules" "$tmp/node_modules"
export ADMIN_PASSWORD="disposable-integration-pass-123" V8BOX_PROFILE=lite DOMAIN=localhost PORT=18741 V8BOX_MASTER_KEY=test-fixture-key V8BOX_ENABLE_CRON=true V8BOX_ENABLE_QUEUE_CONSUMERS=true V8BOX_ENABLE_PREVIEWS=true V8BOX_ENABLE_ACTOR_ALARMS=true
cd "$tmp"
"$root/node_modules/.bin/deno" run --no-lock --node-modules-dir=manual --allow-all server.ts > server.log 2>&1 &
pid=$!
base="http://127.0.0.1:$PORT"
for _ in $(seq 1 50); do
  if curl -fsS --max-time 2 "$base/ready" > /dev/null; then break; fi
  sleep .2
done
curl -fsS "$base/ready" | grep -q '"status":"ready"' || { cat server.log; exit 1; }
fi
export BASE_URL="$base" HOST_HEADER=admin.localhost
export V8BOX_CLI_CONFIG="$tmp/cli-config.json" V8BOX_TEST_CLI="$root/cli.ts"
bash "$root/scripts/test-db-ui.sh"
python3 - "$base" <<'PY'
import json, sys, urllib.request, urllib.error, urllib.parse, http.cookiejar, zipfile, io, time, os
standard=os.environ.get("V8BOX_CI_STANDARD")=="true"
base=sys.argv[1]
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,*a,**k): return None
jar=http.cookiejar.CookieJar()
opener=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar),NoRedirect())
def req(path, method='GET', data=None, headers=None, anon=False):
 h={'Host':'admin.localhost','Accept':'application/json', **(headers or {})}
 if isinstance(data,dict): h['Content-Type']='application/json';data=json.dumps(data).encode()
 if isinstance(data,str): data=data.encode()
 r=urllib.request.Request(base+path,data=data,method=method,headers=h)
 try: response=(urllib.request.build_opener(NoRedirect()) if anon else opener).open(r,timeout=15)
 except urllib.error.HTTPError as e: response=e
 return response.status,response.headers,response.read()
def ok(path, method='GET', data=None, headers=None):
 status,h,b=req(path,method,data,headers);assert status in (200,201),(path,status,b[:300]);return json.loads(b)
def save(name,code):
 from urllib.parse import urlencode
 return ok('/admin/worker/'+name+'.ts','POST',urlencode({'code':code}),{'Content-Type':'application/x-www-form-urlencoded'})
assert req('/admin/api/projects',headers={'Cookie':'admin_session=authenticated'},anon=True)[0]==401
assert req('/admin/login','POST',urllib.parse.urlencode({'username':'admin','password':os.environ['ADMIN_PASSWORD']}),{'Content-Type':'application/x-www-form-urlencoded'})[0]==302
assert req('/admin/api/projects','POST',{'name':'csrf-forbidden'},{'Origin':'https://untrusted.invalid'})[0]==403
token=ok('/admin/api/tokens','POST',{'name':'test-readonly','scopes':['projects:read']})['data']['token']
assert req('/admin/api/projects',headers={'Authorization':'Bearer '+token},anon=True)[0]==200
assert req('/admin/api/projects','POST',{'name':'forbidden'}, {'Authorization':'Bearer '+token},anon=True)[0]==403
assert req('/run/query',anon=True)[0]==401
assert req('/run/echo',anon=True)[0]==200
print('PASS real login, session forgery rejection, CSRF, token scope, legacy worker')
save('integration','export default { fetch(req: Request, env: any) { return new Response("A:"+env.TEST) } }')
ok('/admin/api/secrets','POST',{'projectId':'default','environment':'production','key':'TEST_SECRET','value':'dummy-secret'})
ok('/admin/api/workers/integration/runtime','PUT',{'runtime':'workerd','projectId':'default','bindings':[{'name':'TEST','type':'SECRETS','target':'TEST_SECRET'}]})
s,h,b=req('/run/integration',anon=True);assert (s,b)==(200,b'A:dummy-secret'),(s,b)
version=ok('/admin/api/deployments','POST',{'targetName':'integration.ts','targetType':'worker','environment':'production'})['data']['deployment']['id']
save('integration','export default { fetch() { return new Response("B") } }')
assert req('/run/integration',anon=True)[2]==b'B'
ok('/admin/api/deployments/'+version+'/rollback','POST')
assert req('/run/integration',anon=True)[2]==b'A:dummy-secret'
print('PASS real Workerd TypeScript, secret binding, A/B/rollback response')
# real Worker with scoped data bindings; use a dedicated project.
project=ok('/admin/api/projects','POST',{'name':'binding-fixture'})['data']['project']['id']
save('data-test','''export default { async fetch(req,env){
 if(new URL(req.url).searchParams.has("read"))return Response.json({kv:await env.KV.get("k"),row:await env.DB.prepare("SELECT v FROM t").first("v"),r2:await (await env.BUCKET.get("hello.txt")).text()});
 await env.DB.batch([env.DB.prepare("CREATE TABLE IF NOT EXISTS t(v TEXT)"),env.DB.prepare("INSERT INTO t VALUES (?)").bind("sql-value")]);
 await env.KV.put("k","kv-value");await env.BUCKET.put("hello.txt","object-value");await env.Q.send({job:1});return new Response("done");
 },async scheduled(event,env,ctx){ctx.waitUntil(env.KV.put("scheduled",event.cron));},async queue(batch,env){for(const m of batch.messages){if(m.body.job===2)m.retry();else{await env.KV.put("consumed",JSON.stringify(m.body));m.ack();}}}}''')
for kind,name in [('workers','data-test'),('databases','fixture-db'),('kvNamespaces','fixture-kv'),('buckets','fixture-bucket'),('queues','fixture-queue')]:
 ok('/admin/api/projects/'+project+'/resources','POST',{'kind':kind,'name':name})
# Existing S3 browser bucket creation route.
ok('/admin/s3/buckets','POST','bucketName=fixture-bucket',{'Content-Type':'application/x-www-form-urlencoded'})
bindings=[{'name':n,'type':t,'target':v} for n,t,v in [('DB','DB','fixture-db'),('KV','KV_NAMESPACE','fixture-kv'),('BUCKET','R2_BUCKET','fixture-bucket'),('Q','QUEUE','fixture-queue')]]
runtime={'runtime':'workerd','projectId':project,'bindings':bindings,'queueConsumers':['fixture-queue'],'cronMode':'scheduled'}
ok('/admin/api/workers/data-test/runtime','PUT',runtime)
s,h,b=req('/run/data-test',anon=True);assert (s,b)==(200,b'done'),(s,b)
s,h,b=req('/run/data-test?read=1',anon=True);assert s==200 and json.loads(b)=={'kv':'kv-value','row':'sql-value','r2':'object-value'},(s,b)
assert req('/admin/api/workers/data-test/runtime','PUT',{**runtime,'bindings':[{'name':'KV','type':'KV_NAMESPACE','target':'other'}]})[0]==400
assert req('/admin/api/workers/data-test/runtime','PUT',{**runtime,'projectId':'default'})[0]==403
assert req('/admin/api/d1/fixture-db/query','POST',{'projectId':project,'statements':[{'sql':"ATTACH DATABASE '/tmp/escape.sqlite' AS other",'params':[]}]})[0]==400
assert ok('/admin/api/d1/fixture-db/query','POST',{'projectId':project,'statements':[{'sql':'SELECT v FROM t','params':[]}]})['data'][0]['results'][0]['v']=='sql-value'
ok('/admin/api/cron','POST',{'workerName':'data-test','expression':'* * * * *'})
deadline=time.time()+14
while time.time()<deadline:
 values={x['key']:x['value'] for x in ok('/admin/api/kv')['data'] if x['namespace']=='fixture-kv'}
 if values.get('scheduled')=='* * * * *' and json.loads(values.get('consumed','null'))=={'job':1}:break
 time.sleep(.4)
else: raise AssertionError(('scheduled/queue delivery failed',values))
failed=ok('/admin/api/queues','POST',{'queue':'fixture-queue','body':{'job':2},'maxRetries':1})['data']['id']
deadline=time.time()+8
while time.time()<deadline:
 if any(x['id']==failed and x['status']=='dlq' for x in ok('/admin/api/queues')['data']):break
 time.sleep(.3)
else:raise AssertionError('Queue retry/DLQ not delivered')
assert req('/admin/api/d1/fixture-db/query','POST',{'projectId':project,'statements':[{'sql':'INSERT INTO t VALUES (?)','params':['rollback-test']},{'sql':'INSERT INTO missing VALUES (1)','params':[]}]})[0]==400
assert len(ok('/admin/api/d1/fixture-db/query','POST',{'projectId':project,'statements':[{'sql':'SELECT v FROM t','params':[]}]})['data'][0]['results'])==1
print('PASS Workerd data binding integration, project isolation, D1 SQL denial/rollback, scheduled and queue retry/DLQ handlers')
# Persistent actor class executes inside Workerd; state is visible in the SQLite admin store.
save('actor-test', """export class Counter {
 constructor(state,env){this.state=state;this.env=env;}
 async fetch(request){const count=(await this.state.storage.get('count')||0)+1;await this.state.storage.put('count',count);if(count===2)await this.state.storage.setAlarm(Date.now()+500);return Response.json(count);}
 async alarm(){await this.state.storage.put('alarm-fired',true);}
}
export default {fetch(req,env){return env.COUNTER.get(env.COUNTER.idFromName('stable')).fetch('https://actor.invalid/count');}}""")
ok('/admin/api/projects/'+project+'/resources','POST',{'kind':'workers','name':'actor-test'})
ok('/admin/api/projects/'+project+'/resources','POST',{'kind':'durableObjects','name':'counter-fixture'})
ok('/admin/api/workers/actor-test/runtime','PUT',{'projectId':project,'runtime':'workerd','bindings':[{'name':'COUNTER','type':'DURABLE_OBJECT','target':'counter-fixture','className':'Counter'}]})
assert req('/run/actor-test',anon=True)[2]==b'1'
assert req('/run/actor-test',anon=True)[2]==b'2'
deadline=time.time()+10
while time.time()<deadline:
 if any(r['namespace']=='counter-fixture' and r['key']=='alarm-fired' and r['value']=='true' for r in ok('/admin/api/durable-objects')['data']):break
 time.sleep(.4)
else:raise AssertionError('actor alarm not delivered')
from concurrent.futures import ThreadPoolExecutor
with ThreadPoolExecutor(max_workers=2) as pool:
 assert sorted(pool.map(lambda _:int(req('/run/actor-test',anon=True)[2]),range(2)))==[3,4]
print('PASS persistent actor state, serialized dispatch and alarm')
save('socket-test',"""export default {fetch(req){if(req.headers.get('Upgrade')!=='websocket')return new Response('upgrade needed',{status:426});const [client,server]=Object.values(new WebSocketPair());server.accept();server.addEventListener('message',e=>server.send('echo:'+e.data));return new Response(null,{status:101,webSocket:client});}}""")
ok('/admin/api/workers/socket-test/runtime','PUT',{'runtime':'workerd','bindings':[],'allowWebSocket':True})
import subprocess
subprocess.run(['node','--input-type=module','-e',"""const ws=new WebSocket(process.argv[1]);const timer=setTimeout(()=>process.exit(2),8000);ws.onopen=()=>ws.send('hello');ws.onmessage=e=>{if(e.data!=='echo:hello')process.exit(3);ws.close();clearTimeout(timer);};ws.onerror=()=>process.exit(4);""",base.replace('http','ws')+'/run/socket-test'],check=True,timeout=12)
ok('/admin/api/workers/socket-test/runtime','PUT',{'runtime':'workerd','bindings':[],'allowWebSocket':False})
assert req('/run/socket-test',headers={'Upgrade':'websocket'},anon=True)[0]==426
print('PASS opt-in real Worker WebSocket echo and disabled upgrade denial')

# Preview development secret cannot use the production secret and preview route is a different origin.
ok('/admin/api/secrets','POST',{'projectId':'default','environment':'development','key':'TEST_SECRET','value':'development-only'})
ok('/admin/api/workers/integration/runtime','PUT',{'runtime':'workerd','projectId':'default','bindings':[{'name':'TEST','type':'SECRETS','target':'TEST_SECRET'}],'previewBindings':[{'name':'TEST','type':'SECRETS','target':'TEST_SECRET'}]})
preview=ok('/admin/api/deployments','POST',{'targetName':'integration.ts','targetType':'worker','environment':'preview','source':'export default {fetch(req,env){return new Response("preview:"+env.TEST)}}'})['data']
assert req('/run/integration',anon=True)[2]==b'A:dummy-secret'
assert req('/',headers={'Host':preview['previewHost']},anon=True)[2]==b'preview:development-only'
assert req('/admin/api/deployments/'+preview['deployment']['id']+'/rollback','POST')[0]==400
ok('/admin/api/deployments/'+preview['deployment']['id']+'/promote','POST')
assert req('/run/integration',anon=True)[2]==b'preview:dummy-secret'
assert req('/',headers={'Host':preview['previewHost']},anon=True)[0]==404
ok('/admin/api/deployments/'+version+'/rollback','POST')
assert req('/run/integration',anon=True)[2]==b'A:dummy-secret'
print('PASS separate development preview, explicit promotion and rollback')


def upload(project,text):
 z=io.BytesIO()
 with zipfile.ZipFile(z,'w') as archive:
  archive.writestr('index.html',text)
  archive.writestr('nested/a.txt','nested')
  archive.writestr('_headers','/*\n  X-Test: integration\n')
  archive.writestr('_redirects','/old /new 302\n/spa/* /index.html 200\n')
  archive.writestr('404.html','missing')
 boundary='fixture-boundary'
 parts=[f'--{boundary}\r\nContent-Disposition: form-data; name="project_name"\r\n\r\n{project}\r\n'.encode(),f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="site.zip"\r\nContent-Type: application/zip\r\n\r\n'.encode(),z.getvalue(),f'\r\n--{boundary}--\r\n'.encode()]
 ok('/admin/pages/upload','POST',b''.join(parts),{'Content-Type':'multipart/form-data; boundary='+boundary})
upload('demo','version A')
status,h,b=req('/pages/demo',anon=True);assert status==200 and b==b'version A' and h['X-Test']=='integration',(status,b,h)
assert req('/pages/demo',headers={'If-None-Match':h['ETag']},anon=True)[0]==304
assert req('/pages/demo/nested/a.txt',anon=True)[2]==b'nested'
assert req('/pages/demo/old',anon=True)[0]==302
assert req('/pages/demo/spa/test',anon=True)[2]==b'version A'
assert req('/pages/demo/not-found',anon=True)[0]==404
version=ok('/admin/api/deployments','POST',{'targetName':'demo','targetType':'pages'})['data']['deployment']['id']
upload('demo','version B')
assert req('/pages/demo',anon=True)[2]==b'version B'
ok('/admin/api/deployments/'+version+'/rollback','POST')
assert req('/pages/demo',anon=True)[2]==b'version A'
print('PASS real Pages ZIP, nested asset, headers, ETag, redirect, SPA and rollback')
import base64
buf=io.BytesIO()
with zipfile.ZipFile(buf,'w') as z:z.writestr('index.html','preview-only');z.writestr('nested/a.txt','preview asset')
preview=ok('/admin/api/deployments','POST',{'targetName':'demo','targetType':'pages','environment':'preview','zipBase64':base64.b64encode(buf.getvalue()).decode()})['data']
assert req('/pages/demo',anon=True)[2]==b'version A'
assert req('/',headers={'Host':preview['previewHost']},anon=True)[2]==b'preview-only'
assert req('/nested/a.txt',headers={'Host':preview['previewHost']},anon=True)[2]==b'preview asset'
ok('/admin/api/deployments/'+preview['deployment']['id']+'/promote','POST')
assert req('/pages/demo',anon=True)[2]==b'preview-only'
ok('/admin/api/deployments/'+version+'/rollback','POST')
assert req('/pages/demo',anon=True)[2]==b'version A'
print('PASS isolated Pages preview artifact, promotion and rollback')
ok('/admin/api/routes','POST',{'hostname':'site.fixture.test','targetType':'pages','targetName':'demo','pattern':'/*','tlsMode':'caddy-internal'})
if not standard: assert req('/',headers={'Host':'site.fixture.test'},anon=True)[2]==b'version A'
s,h,b=req('/admin/api/routes/caddy-config');assert s==200 and b'tls internal' in b and b'site.fixture.test' in b
assert req('/admin/api/routes','POST',{'hostname':'admin.localhost','targetName':'demo','targetType':'pages'})[0]==400
assert req('/admin/api/routes','POST',{'hostname':'site.fixture.test','targetName':'demo','targetType':'pages','tlsMode':'caddy-internal'})[0]==400
print('PASS custom host route, conflict rejection and internal TLS config export')


save('cron-test','export default async function(_,args){return {ok:true}}')
ok('/admin/api/cron','POST',{'workerName':'cron-test','expression':'* * * * *'})
deadline=time.time()+12
while time.time()<deadline:
 try:
  if 'SUCCESS' in open('logs/cron-test.log').read(): break
 except FileNotFoundError: pass
 time.sleep(.4)
else: raise AssertionError('Cron worker was not executed')
print('PASS scheduled Worker executed automatically')
ok('/admin/api/kv','POST',{'namespace':'test','key':'key','value':'persistent'})
assert any(r['value']=='persistent' for r in ok('/admin/api/kv')['data'])
ok('/admin/api/durable-objects','POST',{'namespace':'counter','objectId':'one','key':'count','value':'1'})
assert any(r['value']=='1' for r in ok('/admin/api/durable-objects')['data'])
job=ok('/admin/api/queues','POST',{'queue':'test','body':{'kind':'task'},'idempotencyKey':'one'})['data']['id']
assert ok('/admin/api/queues','POST',{'queue':'test','body':{'kind':'task'},'idempotencyKey':'one'})['data']['id']==job
pulled=ok('/admin/api/queues/test/pull','POST',{'batchSize':1})['data'][0]
assert pulled['id']==job and pulled['body']=={'kind':'task'}
assert req('/admin/api/queues/'+job+'/ack','POST',{'leaseToken':'invalid'})[0]==409
ok('/admin/api/queues/'+job+'/ack','POST',{'leaseToken':pulled['leaseToken']})
assert any(r['id']==job and r['status']=='acked' for r in ok('/admin/api/queues')['data'])
print('PASS SQLite KV, object state, queue idempotency/lease/ack')
backup=ok('/admin/api/backups','POST')['data']
bid=backup['manifest']['id']
assert backup['coverage'].startswith('partial-local-only') if standard else backup['coverage']=='local-storage-and-sqlite'
assert ok('/admin/api/backups/'+bid+'/verify')['data']['ok']
restored=ok('/admin/api/backups/'+bid+'/restore-preview','POST')['data']
assert not restored['appliedToLiveData']
import sqlite3, os
db=sqlite3.connect(os.path.join(restored['directory'],'storage','kv.sqlite'))
assert db.execute("SELECT value FROM kv_entries WHERE namespace='test' AND key='key'").fetchone()[0]=='persistent'
print('PASS consistent SQLite backup checksum and isolated restore')
import subprocess
cli_token=ok('/admin/api/tokens','POST',{'name':'test-cli','scopes':['admin:*']})['data']['token']
# Local URL uses IP host allowed by the private control plane.
def cli(*args): return subprocess.check_output(['node',os.environ['V8BOX_TEST_CLI'],*args],text=True)
cli('login','--url',base,'--token',cli_token)
assert json.loads(cli('deployments','list'))['success']
assert json.loads(cli('queue','send','cli-test','{"task":1}'))['success']
print('PASS authenticated CLI deployment listing and queue send')
import re,tempfile
for route,markers in [('/admin/database',['runD1','d1Query']),('/admin/deployments',['dpSource','dpZip','openPreview']),('/admin/routes',['rtTLS','Export Caddy Config']),('/admin/projects',['assignResource']),('/admin/worker/data-test.ts',['runtimeBindings','runtimeQueues','runtimeCron','runtimePreview','runtimeSocket'])]:
 status,h,body=req(route)
 assert status==200 and all(x in body.decode() for x in markers),(route,status)
 for script in re.findall(r'<script(?:\s[^>]*)?>(.*?)</script>',body.decode(),re.S):
  if script.strip():
   with tempfile.NamedTemporaryFile(suffix='.js',mode='w') as f:
    f.write(script);f.flush();subprocess.run(['node','--check',f.name],check=True,capture_output=True)
print('PASS changed admin forms render and inline JavaScript syntax')


PY
if [[ "${V8BOX_CI_STANDARD:-false}" != "true" ]] && grep -q "$ADMIN_PASSWORD" server.log; then echo "Password leaked to log"; exit 1; fi
echo "PLATFORM_INTEGRATION:PASS"
