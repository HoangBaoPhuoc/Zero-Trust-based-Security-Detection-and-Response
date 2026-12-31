"""Check every OPA server's in-memory ACL and decisions via temporary localhost tunnels."""
import json,subprocess,socket,tempfile,time,urllib.request
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[2];OUT=Path(__file__).resolve().parent
src='spiffe://ztlab.local/aws/crapi-workshop';path='/workshop/api/mechanic/receive_report'
graph=yaml.safe_load((ROOT/'policy/service-graph-crapi.yaml').read_text());expected={}
for edge in graph['edges']:
 if edge.get('l4_only'):continue
 a='spiffe://'+graph['trust_domain']+'/'+edge['from'];b='spiffe://'+graph['trust_domain']+'/'+edge['to']
 expected.setdefault(a,{})[b]={r['method']:r['paths'] for r in edge['rules']}
cases=[('callback',src,'GET',path+'?mechanic_code=x&vin=y',True),
 ('other_path',src,'GET','/workshop/api/mechanic/mechanic_report?report_id=1',False),
 ('wrong_method',src,'POST',path+'?vin=y',False),
 ('suffix',src,'GET',path+'_extra?vin=y',False),
 ('other_source','spiffe://ztlab.local/aws/crapi-community','GET',path+'?vin=y',False),
 ('missing_source','','GET',path+'?vin=y',False)]
records=[]
for ctx in ['ctx-aws','ctx-openstack']:
 pods=json.loads(subprocess.check_output(['kubectl','--context',ctx,'--request-timeout=10s','-n','crapi','get','pods','-l','app=opa','-o','json']))['items']
 assert len(pods)==3
 for pod in pods:
  name=pod['metadata']['name']
  with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
  with tempfile.TemporaryFile() as log:
   pf=subprocess.Popen(['kubectl','--context',ctx,'--request-timeout=10s','-n','crapi','port-forward','--address=127.0.0.1','pod/'+name,str(port)+':8181'],stdout=log,stderr=log)
   try:
    deadline=time.monotonic()+150;loaded=False
    while time.monotonic()<deadline:
     if pf.poll() is not None:raise RuntimeError('Temporary tunnel exited')
     try:
      with urllib.request.urlopen(f'http://127.0.0.1:{port}/v1/data/zta/crapi/generated/service_acl',timeout=3) as response:d=json.load(response)
      if d.get('result')==expected:loaded=True;break
     except OSError:pass
     time.sleep(2)
    if not loaded:raise RuntimeError('OPA memory did not load expected ACL: '+ctx+'/'+name)
    checks=[];policy='authz' if ctx=='ctx-aws' else 'crosscloud'
    for label,source,method,target,want in cases:
     inp=dict(attributes=dict(source=dict(principal=source),destination=dict(principal=src),request=dict(http=dict(method=method,path=target,headers={}))))
     req=urllib.request.Request(f'http://127.0.0.1:{port}/v1/data/zta/crapi/{policy}/allow',data=json.dumps({'input':inp}).encode(),headers={'Content-Type':'application/json'})
     with urllib.request.urlopen(req,timeout=5) as response:result=json.load(response).get('result')
     checks.append(dict(case=label,expected=want,actual=result,passed=result is want))
    record=dict(context=ctx,pod=name,ACL_matches_source=True,checks=checks,passed=all(c['passed'] for c in checks));records.append(record)
    print(json.dumps(dict(context=ctx,pod=name,passed=record['passed'])),flush=True)
    assert record['passed']
   finally:
    pf.terminate()
    try:pf.wait(timeout=5)
    except subprocess.TimeoutExpired:pf.kill();pf.wait()
result=dict(role='live_in_memory_policy_checks_not_app_enforcement_or_ML',passed=True,replicas=len(records),checks=sum(len(r['checks']) for r in records),records=records)
(OUT/'live-policy-verification.json').write_text(json.dumps(result,indent=2))
