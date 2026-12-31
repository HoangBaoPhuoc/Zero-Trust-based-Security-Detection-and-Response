import json,socket,subprocess,tempfile,time,urllib.request
from pathlib import Path
OUT=Path(__file__).resolve().parent
with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
with tempfile.TemporaryFile() as log:
 pf=subprocess.Popen(['kubectl','--context','ctx-aws','-n','plg-stack','port-forward','--address=127.0.0.1','deployment/incident-analyzer',str(port)+':8080'],stdout=log,stderr=log)
 try:
  base=f'http://127.0.0.1:{port}'
  for i in range(30):
   try:json.load(urllib.request.urlopen(base+'/health',timeout=2));break
   except OSError:time.sleep(1)
  now=time.time();payload=dict(attack_type='unknown',summary='LAB remediation interval test; synthetic notification excluded from ML',window_start=now-1800,window_end=now-1500,entity='lab-verification',model_id='interval-contract-test')
  req=urllib.request.Request(base+'/alerts',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'})
  response=json.load(urllib.request.urlopen(req,timeout=60))
  result=json.load(urllib.request.urlopen(base+'/evidence/'+response['evidence_id'],timeout=5))
  assert result['interval_start']==payload['window_start'] and result['interval_end']==payload['window_end']
  assert result['collection_status'] in ('complete','partial')
  assert bool(result['query_errors']) == (result['collection_status']=='partial')
  (OUT/'incident-interval-live-final.json').write_text(json.dumps(dict(passed=True,requested=payload,result=result),indent=2))
  print(json.dumps(dict(passed=True,status=result['collection_status'],evidence_id=result['evidence_id'])))
 finally:
  pf.terminate()
  try:pf.wait(timeout=5)
  except subprocess.TimeoutExpired:pf.kill();pf.wait()
