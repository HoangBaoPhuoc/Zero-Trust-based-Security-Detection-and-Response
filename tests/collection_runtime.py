#!/usr/bin/env python3
"""Read-only policy/image snapshot before and after a pilot. No app requests."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parents[1]


def snapshot():
    result={}
    for ctx in ('ctx-aws','ctx-openstack'):
        raw=subprocess.run(['kubectl','--context',ctx,'--request-timeout=10s','-n','crapi',
                            'get','deploy,configmap,pods','-o','json'],check=True,capture_output=True,text=True,timeout=15)
        policies={};deploy={};images={}
        for item in json.loads(raw.stdout)['items']:
            name=item['metadata']['name']
            if item['kind']=='ConfigMap' and name=='opa-policies-crapi':
                for key,body in item.get('data',{}).items():
                    if not key.endswith('.rego'):continue
                    path=ROOT/'opa/crapi-policies'/key
                    if not path.exists() or path.read_text()!=body:raise ValueError('Live policy/source mismatch: '+ctx+'/'+key)
                    policies[key]=hashlib.sha256(body.encode()).hexdigest()
            elif item['kind']=='ConfigMap' and name=='opa-config':
                policies['opa-config']=hashlib.sha256(json.dumps(item.get('data',{}),sort_keys=True).encode()).hexdigest()
            elif item['kind']=='Deployment':
                desired=item['spec'].get('replicas',1)
                if item.get('status',{}).get('readyReplicas',0)<desired:raise ValueError('Deployment not ready: '+ctx+'/'+name)
                deploy[name]=[c['image'] for c in item['spec']['template']['spec']['containers']]
            elif item['kind']=='Pod' and item.get('status',{}).get('phase')=='Running':
                app=item['metadata'].get('labels',{}).get('app','')
                for container in item.get('status',{}).get('containerStatuses',[]):
                    images.setdefault(app,set()).add(container.get('imageID',''))
        required={'crosscloud_crapi.rego','service_acl.rego','zta_crapi.rego','opa-config'}
        if set(policies)!=required:raise ValueError('Required policy/config absent: '+ctx)
        result[ctx]=dict(policy_sha256=policies,deployments=deploy,
                         running_image_ids={k:sorted(v) for k,v in images.items() if k in deploy})
        mesh=subprocess.run(['kubectl','--context',ctx,'--request-timeout=10s','-n','istio-system',
                             'get','configmap','istio','-o','json'],check=True,capture_output=True,text=True,timeout=15)
        mesh_data=json.loads(mesh.stdout)['data']
        result[ctx]['mesh_config_sha256']=hashlib.sha256(json.dumps(mesh_data,sort_keys=True).encode()).hexdigest()
        scoped={}
        for namespace in ('crapi','identity'):
            response=subprocess.run(['kubectl','--context',ctx,'--request-timeout=10s','-n',namespace,
                'get','authorizationpolicies.security.istio.io,peerauthentications.security.istio.io,networkpolicies.networking.k8s.io',
                '-o','json'],check=True,capture_output=True,text=True,timeout=15)
            for item in json.loads(response.stdout)['items']:
                key=namespace+'/'+item['kind']+'/'+item['metadata']['name']
                scoped[key]=hashlib.sha256(json.dumps(item.get('spec',{}),sort_keys=True).encode()).hexdigest()
        result[ctx]['enforcement_resource_sha256']=scoped
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True)
    p.add_argument('--compare',type=Path);a=p.parse_args()
    if a.out.exists():p.error('Preserve previous snapshot')
    current=snapshot();passed=not a.compare or current==json.loads(a.compare.read_text())['snapshot']
    a.out.write_text(json.dumps(dict(passed=passed,snapshot=current,
        scope='ConfigMap policies/config and deployment/image metadata; not proof of every OPA process memory or complete mTLS coverage'),indent=2))
    if not passed:raise SystemExit('Runtime policy/image snapshot changed during collection')
