#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
pid=""
cleanup() { if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT
cp -R "$root"/{server.ts,deps.ts,types.ts,deno.json,package.json,core,ui,functions} "$tmp/"
ln -s "$root/node_modules" "$tmp/node_modules"
export ADMIN_PASSWORD="disposable-integration-pass-123" V8BOX_PROFILE=lite DOMAIN=localhost PORT=18741 V8BOX_MASTER_KEY=test-fixture-key V8BOX_ENABLE_CRON=true
cd "$tmp"
"$root/node_modules/.bin/deno" run --no-lock --node-modules-dir=manual --allow-all server.ts > server.log 2>&1 &
pid=$!
base="http://127.0.0.1:$PORT"
for _ in $(seq 1 50); do
  if curl -fsS --max-time 2 "$base/ready" > /dev/null; then break; fi
  sleep .2
done
curl -fsS "$base/ready" | grep -q '"status":"ready"' || { cat server.log; exit 1; }
export BASE_URL="$base" HOST_HEADER=admin.localhost
export V8BOX_CLI_CONFIG="$tmp/cli-config.json" V8BOX_TEST_CLI="$root/cli.ts"
bash "$root/scripts/test-db-ui.sh"
python3 - "$base" <<'PY'
import json, sys, urllib.request, urllib.error, http.cookiejar, zipfile, io, time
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
assert req('/admin/login','POST','username=admin&password=disposable-integration-pass-123',{'Content-Type':'application/x-www-form-urlencoded'})[0]==302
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
assert backup['coverage']=='local-storage-and-sqlite'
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

PY
if grep -q "$ADMIN_PASSWORD" server.log; then echo "Password leaked to log"; exit 1; fi
echo "PLATFORM_INTEGRATION:PASS"
