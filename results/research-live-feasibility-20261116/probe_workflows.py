"""Bounded lab feasibility probe; no model fitting, policy updates or traffic markers."""
from pathlib import Path
import fcntl,hashlib,json,os,subprocess,sys,tempfile,time
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'ml')]
from verified_bola_collector import EvidenceClient,classify_response
from b_directions_pilot import report_id,report_matches
OUT=Path(__file__).resolve().parent/'workflow-probe'
ACTORS=['victim01','victim02']

def save(path,data):
 path.write_text(json.dumps(data,indent=2));path.chmod(0o600)

def run():
 if OUT.exists():raise ValueError('Preserve previous probe')
 OUT.mkdir(mode=0o700)
 lock=open('/tmp/ztlab-matched-v2.lock','a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
 config=dict(base='https://crapi.ztlab.local:18444',resolve='crapi.ztlab.local:18444:127.0.0.1',
  ca=str(ROOT/'deploy/vendor/device-ca/device-ca.crt'),
  cert=str(ROOT/'deploy/vendor/device-ca/issued/test-compliant/device.crt'),
  key=str(ROOT/'deploy/vendor/device-ca/issued/test-compliant/device.key'),
  user_agent='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0 Safari/537.36',
  loki='http://localhost:13100',jars={})
 start=time.time(); created=[];checks=[]
 with tempfile.TemporaryDirectory(prefix='research-workflow-') as private:
  os.chmod(private,0o700)
  try:
   for actor in ACTORS:
    env=dict(os.environ,BROWSER_UA=config['user_agent'])
    cmd='source tests/lib/crapi_common.sh; IFS= read -r probe_password; crapi_login "$1" "$probe_password" "$BROWSER_UA"'
    r=subprocess.run(['bash','-c',cmd,'research-login',actor],cwd=ROOT,input='Test1234!\n',text=True,capture_output=True,timeout=90,env=env)
    if r.returncode:raise RuntimeError('Lab login failed')
    jar=Path(r.stdout.strip())
    if jar.parent!=Path('/tmp') or not jar.name.startswith('crapi_cj.') or not jar.is_file():raise RuntimeError('Invalid login output')
    target=Path(private)/(actor+'.cookies');jar.replace(target);target.chmod(0o600);config['jars'][actor]=str(target)
   client=EvidenceClient(config,OUT);fixtures={}
   for actor in ACTORS:
    code,body,row=client.request(actor,'GET','/identity/api/v2/vehicle/vehicles');client.record(row)
    vehicles=body if isinstance(body,list) else body.get('vehicles',[]) if isinstance(body,dict) else []
    if code!=200 or not vehicles:raise RuntimeError('Own vehicle unavailable')
    car=vehicles[0];fixtures[actor]=dict(vehicle_id=car['uuid'],vin=car['vin'],email=actor+'@ztlab.local')
    code,body,row=client.request(actor,'GET','/workshop/api/mechanic/');client.record(row)
    mechanics=body.get('mechanics',[]) if isinstance(body,dict) else []
    if code!=200 or not mechanics:raise RuntimeError('Mechanic discovery failed')
    payload=dict(mechanic_code=mechanics[0]['mechanic_code'],vin=car['vin'],
      problem_details='Kiem tra bao duong dinh ky',mechanic_api='http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report',
      repeat_request_if_failed=False,number_of_repeats=1)
    code,body,row=client.request(actor,'POST','/workshop/api/merchant/contact_mechanic',payload)
    raw=json.dumps(body,sort_keys=True,separators=(',',':')).encode();evidence=OUT/('creation-'+actor+'.json');evidence.write_bytes(raw);evidence.chmod(0o600)
    row['creation_response_sha256']=hashlib.sha256(raw).hexdigest();client.record(row)
    if code!=200:raise RuntimeError('Report creation blocked or failed; no bypass')
    rid=report_id(body);fixtures[actor]['report_id']=rid;created.append({'owner':actor,'report_id':rid})
   save(OUT/'fixtures.json',dict(role='offline_ground_truth_only_never_model_features',fixtures=fixtures,created_reports=created,available_at=time.time()))
   for workflow in ['vehicle_location','mechanic_report']:
    # Same two identities each perform own and foreign reads; no label is sent to the target.
    for actor in ACTORS:
     for owner in ACTORS:
      f=fixtures[owner]
      path='/identity/api/v2/vehicle/'+f['vehicle_id']+'/location' if workflow=='vehicle_location' else '/workshop/api/mechanic/mechanic_report?report_id='+str(f['report_id'])
      code,body,row=client.request(actor,'GET',path,phase='measurement',workflow=workflow)
      expected='benign' if actor==owner else 'attack'
      observed=classify_response(workflow,actor,owner,f,code,body)
      row.update(offline_expected=expected,offline_observed=observed,owner=owner);client.record(row)
      checks.append(dict(workflow=workflow,actor=actor,owner=owner,request_id=row['request_id'],http_code=code,expected=expected,observed=observed,passed=expected==observed))
      if expected!=observed:raise RuntimeError('Unexpected workflow response; stop without retry')
   result=dict(role='bounded_live_feasibility_not_ML_dataset_or_confirmation',passed=True,start=start,end=time.time(),checks=checks,created_reports=created,
    limits='Eight sequential reads without warmup/matched-window design. Verifies response/workflow feasibility only; no ML gain or complete authorization oracle claim. Two report fixtures intentionally retained as evidence.')
   save(OUT/'result.json',result)
   print(json.dumps({'passed':True,'measured_requests':len(checks),'created_reports':len(created),'checks':[{k:r[k] for k in ['workflow','http_code','expected','observed']} for r in checks]},indent=2))
  except Exception as error:
   save(OUT/'failure.json',dict(role='feasibility_failure_not_ML_result',failure_type=type(error).__name__,created_reports=created,checks=checks,start=start,end=time.time()))
   raise
if __name__=='__main__':run()
