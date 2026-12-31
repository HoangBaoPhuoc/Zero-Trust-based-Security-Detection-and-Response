"""Two read-only lab requests: legitimate read and admin read; no notifications."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,tempfile,time,uuid
ROOT=Path(__file__).resolve().parents[2];OUT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tests'));from matched_bola_v2 import ensure_isolation
ensure_isolation()
start=time.time();base='https://crapi.ztlab.local:18444';ca=ROOT/'deploy/vendor/device-ca';jar=None
try:
 command='source tests/lib/crapi_common.sh; IFS= read -r probe_password; crapi_login "$1" "$probe_password" "$BROWSER_UA"'
 r=subprocess.run(['bash','-c',command,'audit-login','demoadmin'],cwd=ROOT,input=next(c['value'] for u in json.loads((ROOT/'k8s/keycloak/realm-config.json').read_text())['users'] if u['username']=='demoadmin' for c in u['credentials'] if c['type']=='password')+'\n',text=True,capture_output=True,timeout=90,check=True)
 jar=Path(r.stdout.strip());assert jar.parent==Path('/tmp') and jar.name.startswith('crapi_cj.') and jar.is_file()
 rows=[]
 for path in ['/workshop/api/shop/products?limit=1','/workshop/api/management/users/all?limit=1']:
  rid=str(uuid.uuid4())
  cmd=['curl','--silent','--show-error','--max-time','25','--cacert',str(ca/'device-ca.crt'),'--cert',str(ca/'issued/test-compliant/device.crt'),'--key',str(ca/'issued/test-compliant/device.key'),'--resolve','crapi.ztlab.local:18444:127.0.0.1','--cookie',str(jar),'--header','x-request-id: '+rid,'--header','x-correlation-id: '+rid,'--user-agent','Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36','--write-out','\n%{http_code}',base+path]
  response=subprocess.run(cmd,capture_output=True,text=True,timeout=30,check=True)
  raw,_,code=response.stdout.rpartition('\n')
  try:body=json.loads(raw)
  except ValueError:body=None
  rows.append(dict(actor='demoadmin',method='GET',path=path,http_code=int(code),request_id=rid,response_sha256=hashlib.sha256(raw.encode()).hexdigest(),response_top_level_keys=sorted(body) if isinstance(body,dict) else [],users_returned=len(body.get('users',[])) if isinstance(body,dict) and isinstance(body.get('users'),list) else None))
 result=dict(passed=None,role='bounded_read_only_BFLA_probe_not_ML_data',start=start,end=time.time(),checks=rows)
 (OUT/'bfla-admin-positive.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
finally:
 if jar is not None:jar.unlink(missing_ok=True)
