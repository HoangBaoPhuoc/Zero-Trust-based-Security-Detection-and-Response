import itertools,json,socket,subprocess,tempfile,time,urllib.request
from pathlib import Path
OUT=Path(__file__).resolve().parent;ROOT=OUT.parents[1]
expected=(ROOT/'opa/crapi-policies/zta_crapi.rego').read_text()
records=[]
for ctx in ['ctx-aws','ctx-openstack']:
 pods=json.loads(subprocess.check_output(['kubectl','--context',ctx,'-n','crapi','get','pods','-l','app=opa','-o','json']))['items']
 for pod in pods:
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  with tempfile.TemporaryFile() as log:
   pf=subprocess.Popen(['kubectl','--context',ctx,'-n','crapi','port-forward','--address=127.0.0.1','pod/'+pod['metadata']['name'],str(port)+':8181'],stdout=log,stderr=log)
   try:
    deadline=time.monotonic()+100
    while True:
     try:
      policies=json.load(urllib.request.urlopen(f'http://127.0.0.1:{port}/v1/policies',timeout=2))
      loaded=any(p['raw']==expected for p in policies['result'])
      if loaded:break
     except OSError:pass
     if time.monotonic()>deadline:raise RuntimeError('Updated policy not loaded')
     time.sleep(2)
    count=0
    for role,method,path in itertools.product(['crapi-user','crapi-mechanic','soc-analyst','crapi-admin'],['GET','HEAD','OPTIONS','POST','TRACE'],['/workshop/api/management/users/all?limit=1','/identity/api/v2/admin/videos/1','/workshop/api/mechanic/mechanic_report?report_id=1']):
     query='data.zta.crapi.authz.role_permits_action with data.zta.crapi.authz.realm_roles as '+json.dumps([role])+' with data.zta.crapi.authz.method as '+json.dumps(method)+' with data.zta.crapi.authz.path as '+json.dumps(path)
     req=urllib.request.Request(f'http://127.0.0.1:{port}/v1/query',data=json.dumps({'query':query}).encode(),headers={'Content-Type':'application/json'})
     result=json.load(urllib.request.urlopen(req,timeout=5));actual=bool(result.get('result'))
     want=(method in ['GET','HEAD','OPTIONS'] if 'mechanic_report' in path else role=='crapi-admin' and method!='TRACE')
     if 'mechanic_report' in path and method=='POST':want=role in ['crapi-admin','crapi-mechanic']
     assert actual==want,(ctx,pod['metadata']['name'],role,method,path,result,want)
     count+=1
    records.append(dict(context=ctx,pod=pod['metadata']['name'],source_matches=True,checks=count,passed=True))
    print(json.dumps(records[-1]),flush=True)
   finally:
    pf.terminate()
    try:pf.wait(timeout=5)
    except subprocess.TimeoutExpired:pf.kill();pf.wait()
(OUT/'opa-rbac-verification.json').write_text(json.dumps(dict(passed=True,checks=sum(r['checks'] for r in records),replicas=records),indent=2))
