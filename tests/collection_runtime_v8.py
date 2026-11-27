#!/usr/bin/env python3
"""Read-only policy/image snapshot before and after a collection chunk (v8). No app requests.

Differences from collection_runtime.py (v7, left untouched):
  * the v6 object-verdict policies that are live on the clusters are accepted. Each cluster must hold exactly the expected
    policy keys; the source of every key is looked up in opa/crapi-policies/ first, then in v6/opa/. v7 only knew the first
    directory, so every v7 chunk was rejected with "Live policy/source mismatch: ctx-aws/object_authz_v6.rego".
  * the snapshot also records an INVENTORY (pods, nodes, images, policy text sizes). The inventory is evidence for the
    dataset documentation; it is deliberately kept outside `snapshot`, so a pod restart does not fail the before/after compare.
  * with --dump-dir the exact policy bodies that were live are written next to the chunk (policy versioning for offline replay).
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE_DIRS = (ROOT / 'opa' / 'crapi-policies', ROOT / 'v6' / 'opa')
COMMON = {'crosscloud_crapi.rego', 'service_acl.rego', 'zta_crapi.rego'}
OBJECT_POLICY = {'ctx-aws': 'object_authz_v6.rego', 'ctx-openstack': 'object_authz_v6_crosscloud.rego'}
CONTEXTS = tuple(OBJECT_POLICY)


def source_of(key, dirs=SOURCE_DIRS):
    for directory in dirs:
        path = Path(directory) / key
        if path.exists():
            return path
    return None


def kubectl_json(ctx, *args):
    raw = subprocess.run(['kubectl', '--context', ctx, '--request-timeout=10s', *args, '-o', 'json'],
                         check=True, capture_output=True, text=True, timeout=15)
    return json.loads(raw.stdout)


def snapshot(contexts=CONTEXTS, dirs=SOURCE_DIRS, kube=kubectl_json, dump_dir=None):
    result, inventory = {}, {}
    for ctx in contexts:
        policies, deploy, images, pods = {}, {}, {}, []
        for item in kube(ctx, '-n', 'crapi', 'get', 'deploy,configmap,pods')['items']:
            name = item['metadata']['name']
            if item['kind'] == 'ConfigMap' and name == 'opa-policies-crapi':
                for key, body in item.get('data', {}).items():
                    if not key.endswith('.rego'):
                        continue
                    path = source_of(key, dirs)
                    if path is None or path.read_text() != body:
                        raise ValueError('Live policy/source mismatch: ' + ctx + '/' + key)
                    policies[key] = hashlib.sha256(body.encode()).hexdigest()
                    if dump_dir:
                        target = Path(dump_dir) / ctx
                        target.mkdir(parents=True, exist_ok=True)
                        (target / key).write_text(body)
            elif item['kind'] == 'ConfigMap' and name == 'opa-config':
                policies['opa-config'] = hashlib.sha256(json.dumps(item.get('data', {}), sort_keys=True).encode()).hexdigest()
            elif item['kind'] == 'Deployment':
                desired = item['spec'].get('replicas', 1)
                if item.get('status', {}).get('readyReplicas', 0) < desired:
                    raise ValueError('Deployment not ready: ' + ctx + '/' + name)
                deploy[name] = [c['image'] for c in item['spec']['template']['spec']['containers']]
            elif item['kind'] == 'Pod' and item.get('status', {}).get('phase') == 'Running':
                app = item['metadata'].get('labels', {}).get('app', '')
                for container in item.get('status', {}).get('containerStatuses', []):
                    images.setdefault(app, set()).add(container.get('imageID', ''))
                pods.append(dict(app=app, pod=name, node=item['spec'].get('nodeName', ''),
                                 service_account=item['spec'].get('serviceAccountName', '')))
        required = COMMON | {OBJECT_POLICY[ctx], 'opa-config'}
        if set(policies) != required:
            raise ValueError('Required policy/config absent or unexpected: ' + ctx + ' ' + ','.join(sorted(set(policies) ^ required)))
        result[ctx] = dict(policy_sha256=policies, deployments=deploy,
                           running_image_ids={k: sorted(v) for k, v in images.items() if k in deploy})
        mesh = kube(ctx, '-n', 'istio-system', 'get', 'configmap', 'istio')['data']
        result[ctx]['mesh_config_sha256'] = hashlib.sha256(json.dumps(mesh, sort_keys=True).encode()).hexdigest()
        scoped = {}
        for namespace in ('crapi', 'identity'):
            listing = kube(ctx, '-n', namespace, 'get',
                           'authorizationpolicies.security.istio.io,peerauthentications.security.istio.io,networkpolicies.networking.k8s.io')
            for item in listing['items']:
                key = namespace + '/' + item['kind'] + '/' + item['metadata']['name']
                scoped[key] = hashlib.sha256(json.dumps(item.get('spec', {}), sort_keys=True).encode()).hexdigest()
        result[ctx]['enforcement_resource_sha256'] = scoped
        inventory[ctx] = dict(pods=sorted(pods, key=lambda p: (p['app'], p['pod'])))
    return result, inventory


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--compare', type=Path)
    p.add_argument('--dump-dir', type=Path, help='write the live policy bodies here (new directory content only)')
    a = p.parse_args()
    if a.out.exists():
        p.error('Preserve previous snapshot')
    current, inventory = snapshot(dump_dir=a.dump_dir)
    passed = not a.compare or current == json.loads(a.compare.read_text())['snapshot']
    a.out.write_text(json.dumps(dict(passed=passed, snapshot=current, inventory=inventory,
        scope='ConfigMap policies/config and deployment/image metadata; not proof of every OPA process memory or complete mTLS coverage'), indent=2))
    if not passed:
        raise SystemExit('Runtime policy/image snapshot changed during collection')
