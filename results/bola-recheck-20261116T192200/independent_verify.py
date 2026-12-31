"""Independent ownership/response/trace/window checks, without collector label helpers."""
from pathlib import Path
from urllib.parse import parse_qsl,urlsplit
import csv,gzip,hashlib,json,math
OUT=Path(__file__).resolve().parent
TRAFFIC=OUT/'traffic'


def require(condition,message):
 if not condition:raise AssertionError(message)


def main():
 rows=[json.loads(line) for line in (TRAFFIC/'requests.jsonl').read_text().splitlines()]
 fixtures=json.loads((TRAFFIC/'fixtures-offline.json').read_text())
 bodies={}
 for row in rows:
  file=TRAFFIC/row['response_evidence_file']
  require(file.resolve().parent==(TRAFFIC/'response-evidence').resolve(),'Evidence path')
  require(hashlib.sha256(file.read_bytes()).hexdigest()==row['response_evidence_sha256'],'Evidence digest')
  bodies[row['request_id']]=json.loads(file.read_text())
 owners=fixtures['owners'];owned={}
 for actor,fixture in owners.items():
  listed=[r for r in rows if r['entity']==actor and r['method']=='GET' and r['path']=='/identity/api/v2/vehicle/vehicles']
  require(len(listed)==1 and listed[0]['http_code']==200,'Unique authenticated owner inventory')
  body=bodies[listed[0]['request_id']];inventory=body if isinstance(body,list) else body['vehicles']
  require(any(car.get('uuid')==fixture['vehicle_id'] and car.get('vin')==fixture['vin'] for car in inventory),'Vehicle ownership response')
  require(fixture['vehicle_id'] not in owned,'Vehicles shared between fixtures')
  owned[fixture['vehicle_id']]=actor
 report_owners={}
 for row in rows:
  if row['method']!='POST' or row['path']!='/workshop/api/merchant/contact_mechanic':continue
  require(row['http_code']==200 and row['creation_payload']['vin']==owners[row['entity']]['vin'],'Creation VIN owner')
  body=bodies[row['request_id']];rid=str(body['response_from_mechanic_api']['id'])
  require(rid not in report_owners,'Report ID reused')
  report_owners[rid]=row['entity']
 checks=[];truth={}
 for row in rows:
  if row['phase']!='measurement':continue
  body=bodies[row['request_id']]
  require(row['http_code']==200 and row['curl_exit']==0,'Read did not succeed; classify separately')
  if row['workflow']=='vehicle_location':
   actual_owner=owned[row['object_id']];f=owners[actual_owner]
   require(body.get('carId')==row['object_id'] and body.get('email')==f['email'],'Wrong vehicle/owner in response')
   require(urlsplit(row['path']).path=='/identity/api/v2/vehicle/'+row['object_id']+'/location','Vehicle target path')
   loc=body.get('vehicleLocation',{})
   for key,bound in [('latitude',90),('longitude',180)]:
    value=loc.get(key)
    require(not isinstance(value,bool) and value is not None and math.isfinite(float(value)) and abs(float(value))<=bound,'Invalid coordinates')
  else:
   require(row['workflow']=='mechanic_report','Unknown workflow')
   rid=dict(parse_qsl(urlsplit(row['path']).query))['report_id']
   require(str(body.get('id'))==str(rid)==str(row['object_id']),'Wrong report ID returned')
   actual_owner=report_owners[rid]
   require(body.get('vehicle',{}).get('vin')==owners[actual_owner]['vin'],'Wrong report VIN')
  expected='benign' if row['entity']==actual_owner else 'attack'
  require(row['origin_label']==expected==row['verified_label'],'Collector origin disagrees with independent ownership')
  expected_outcome='own_read_verified' if expected=='benign' else 'unauthorized_read_verified'
  require(row['actual_outcome']==expected_outcome,'Collector outcome disagrees with response')
  truth[row['request_id']]=expected
  checks.append(dict(request_id=row['request_id'],actor=row['entity'],workflow=row['workflow'],expected=expected,
   response_object_verified=True,http_code=row['http_code'],passed=True))
 # Derive transport-ID mapping directly from raw OPA headers (not the saved primary map).
 mapping={r['request_id']:set() for r in rows};opa_raw=[]
 with gzip.open(OUT/'raw/c0001-recheck/opa.jsonl.gz','rt') as file:
  for line in file:
   item=json.loads(line);body=json.loads(item['line']);attrs=(body.get('input') or {}).get('attributes') or {}
   h=((attrs.get('request') or {}).get('http') or {}).get('headers') or {}
   cid=h.get('x-correlation-id');rid=h.get('x-request-id')
   if cid in mapping and rid:mapping[cid].add(rid)
   opa_raw.append((body,h))
 for request_id,ids in mapping.items():require(len(ids)==1,'Ambiguous or missing transport mapping '+request_id)
 mapping={key:next(iter(value)) for key,value in mapping.items()}
 saved=json.loads((OUT/'dataset/request-id-map.json').read_text());require(mapping==saved,'Primary trace map differs from independent raw mapping')
 # Decode claim metadata only; authentication was performed by BFF/PDP, not this decoder.
 import base64
 actor_roles={}
 for row in rows:
  rid=mapping[row['request_id']]
  for body,h in opa_raw:
   if h.get('x-request-id')!=rid:continue
   token=h.get('x-access-token','').removeprefix('Bearer ')
   if token.count('.')!=2:continue
   payload=token.split('.')[1]
   claims=json.loads(base64.urlsafe_b64decode(payload+'='*((-len(payload))%4)))
   if claims.get('preferred_username')==row['entity']:
    actor_roles[row['entity']]=claims.get('realm_access',{}).get('roles',[])
 for actor in owners:
  require(actor in actor_roles and 'crapi-admin' not in actor_roles[actor] and 'crapi-user' in actor_roles[actor],'Actor is not verified as ordinary user')
 # Use persisted canonical event stream to verify every ledger row and actual feature-window label.
 cache=OUT/'dataset/events/c0001-recheck.jsonl.gz'
 meta=json.loads((OUT/'dataset/events/c0001-recheck.meta.json').read_text());fields=meta['cache_fields']
 with gzip.open(cache,'rt') as file:events=[dict(zip(fields,json.loads(line))) for line in file]
 resolved={mapping[r['request_id']]:r for r in rows}
 for check in checks:
  row=next(r for r in rows if r['request_id']==check['request_id']);rid=mapping[row['request_id']]
  observed=[e for e in events if e['req_id']==rid and e['entity']==row['entity'] and e['method']==row['method'] and e['path']==row['path']]
  require(any(e['stream']=='envoy' and str(e['code'])=='200' for e in observed),'Missing HTTP trace')
  require(any(e['stream']=='opa' and e['decision'] is True and str(e.get('src','')).startswith('spiffe://') for e in observed),'Missing allow PDP trace')
  check.update(http_trace_verified=True,opa_allow_verified=True)
 with gzip.open(next((OUT/'dataset/features').glob('*.csv.gz')),'rt') as file:windows=list(csv.DictReader(file))
 counts={};evaluated=0
 for window in windows:
  entity=window['entity'];start=float(window['window_start']);end=float(window['window_end'])
  require(end-start==300 and end%60==0,'Wrong window grid')
  http=[e for e in events if e['stream']=='envoy' and e['entity']==entity and start<=e['ts']<end]
  known=[];unknown=False;excluded=False
  for event in http:
   row=resolved.get(event['req_id'])
   if row is None or row['entity']!=entity or row['method']!=event['method'] or row['path']!=event['path']:
    unknown=True;continue
   known.append(row)
   excluded |= row['phase'] in ('setup','precondition') or bool(row.get('exclude_from_evaluation'))
  attacks=[r for r in known if r['phase']=='measurement' and truth[r['request_id']]=='attack']
  if attacks:expected='attack'
  elif unknown or excluded or not known or any(r.get('verified_label')!='benign' for r in known):expected='attack_idle'
  else:expected='benign'
  require(window['label']==expected,'Window label disagrees with independent request-origin oracle')
  require(int(float(window['n_req']))==len(http),'A request count is not HTTP count')
  if expected in ('benign','attack'):
   counts[expected]=counts.get(expected,0)+1;evaluated+=1
 require(counts.get('benign',0)>0 and counts.get('attack',0)>0,'No pure benign/attack windows')
 # Evidence-only labels and fixtures must never enter any recipe.
 schema=json.loads((OUT/'experiment-data/schema.json').read_text())
 forbidden={'owner','origin_label','verified_label','actual_outcome','label','episode_id','pair_id','run_id','request_id'}
 for name,columns in schema['recipes'].items():require(not forbidden.intersection(columns),'Ground truth in recipe '+name)
 result=dict(passed=True,role='independent_functional_check_not_model_acceptance',measured_checks=checks,
  ordinary_actor_roles=actor_roles,windows_checked=len(windows),eligible_label_windows=counts,
  response_exact_object_verified=True,trace_mapping_verified=True,model_input_label_leakage_check=True,
  model_history_verified=False,proposal_acceptance_established=False,
  limits='Controlled owner-only crAPI vehicle/report fixtures, no sharing. Signature verification occurs at live BFF/PDP; local JWT decode only inspects attribution/roles. No training, no independence or 150h exposure claim.')
 (OUT/'independent-verification.json').write_text(json.dumps(result,indent=2)+'\n')
 print(json.dumps(dict(passed=True,reads=len(checks),windows=len(windows),labels=counts)))


if __name__=='__main__':main()
