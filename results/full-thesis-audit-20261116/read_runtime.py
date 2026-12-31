"""Sanitized read-only runtime inventory for acceptance audit; never reads Secrets."""
import json,subprocess
from pathlib import Path
OUT=Path(__file__).resolve().parent
records={}
for ctx in ['ctx-aws','ctx-openstack']:
 scopes={}
 for namespace in ['crapi','identity','istio-system']:
  result=subprocess.run(['kubectl','--context',ctx,'--request-timeout=10s','-n',namespace,'get','pods,deploy,sts,peerauthentications,authorizationpolicies,destinationrules','-o','json'],text=True,capture_output=True,timeout=25)
  if result.returncode:
   scopes[namespace]={'read_error':True};continue
  objects=[]
  for item in json.loads(result.stdout)['items']:
   kind=item['kind'];name=item['metadata']['name'];entry=dict(kind=kind,name=name)
   if kind=='Pod':
    entry.update(phase=item.get('status',{}).get('phase'),containers=[c['name'] for c in item['spec']['containers']],service_account=item['spec'].get('serviceAccountName'),ready=all(c.get('ready') for c in item.get('status',{}).get('containerStatuses',[])),mesh_annotations={k:v for k,v in item['metadata'].get('annotations',{}).items() if any(x in k for x in ['exclude','include','sidecar.istio.io/inject'])})
   elif kind in ['Deployment','StatefulSet']:
    entry.update(desired=item['spec'].get('replicas',1),ready=item.get('status',{}).get('readyReplicas',0))
   else:entry['spec']=item['spec']
   objects.append(entry)
  scopes[namespace]=objects
 records[ctx]=scopes
(OUT/'runtime-inventory.json').write_text(json.dumps(records,indent=2))
for ctx,scopes in records.items():
 print(ctx)
 for namespace,items in scopes.items():
  if not isinstance(items,list):continue
  for item in items:
   if item['kind']=='Pod' and item['phase']=='Running':print(namespace,item['name'],'containers',','.join(item['containers']),'ready',item['ready'],'exclusions',item['mesh_annotations'])
   elif item['kind']=='PeerAuthentication':print(namespace,'PeerAuthentication',item['name'],item['spec'])
