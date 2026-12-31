"""Read active Envoy certificate identities and authz filters; no private keys saved."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json,subprocess
OUT=Path(__file__).resolve().parent
workloads=[('ctx-aws','crapi',name) for name in ['waf','bff','crapi-web','crapi-community','crapi-workshop']]+[('ctx-openstack','crapi','crapi-identity'),('ctx-openstack','identity','keycloak')]
def walk(d):
 if isinstance(d,dict):
  yield d
  for v in d.values():yield from walk(v)
 elif isinstance(d,list):
  for v in d:yield from walk(v)
def inspect(target):
 ctx,ns,name=target;base=['kubectl','--context',ctx,'--request-timeout=10s','-n',ns,'exec','deploy/'+name,'-c','istio-proxy','--','pilot-agent','request','GET']
 records=[]
 for path in ['certs','config_dump?resource=dynamic_listeners']:
  r=subprocess.run(base+[path],text=True,capture_output=True,timeout=35);r.check_returncode();records.append(json.loads(r.stdout))
 certs=[];filters=[]
 for d in walk(records[0]):
  for alt in d.get('subject_alt_names',[]):
   if alt.get('uri','').startswith('spiffe://'):certs.append(dict(uri=alt['uri'],valid_from=d.get('valid_from'),expiration_time=d.get('expiration_time')))
 for d in walk(records[1]):
  if d.get('name')=='envoy.filters.http.ext_authz':
   c=d.get('typed_config',{});filters.append(dict(failure_mode_allow=c.get('failure_mode_allow',False),timeout=c.get('grpc_service',{}).get('timeout'),cluster=c.get('grpc_service',{}).get('envoy_grpc',{}).get('cluster_name')))
 certs=list({json.dumps(c,sort_keys=True):c for c in certs}.values());filters=list({json.dumps(c,sort_keys=True):c for c in filters}.values())
 return dict(context=ctx,namespace=ns,workload=name,certificates=certs,ext_authz=filters,has_SPIFFE_certificate=bool(certs),has_authz_filter=bool(filters))
with ThreadPoolExecutor(max_workers=3) as pool:rows=list(pool.map(inspect,workloads))
(OUT/'active-proxy-state.json').write_text(json.dumps(rows,indent=2))
for r in rows:print(json.dumps({k:r[k] for k in ['context','workload','has_SPIFFE_certificate','has_authz_filter','ext_authz']}))
