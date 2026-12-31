"""M2: regenerated Rego ACL and NetworkPolicy (from the graph) vs what is applied on both clusters, and Rego vs NetworkPolicy pod-to-pod edges."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import yaml
S = Path(sys.argv[1]); g = yaml.safe_load((S/'policy/service-graph-crapi.yaml').read_text()); out = {}
def k(c, *a): return json.loads(subprocess.run(['kubectl','--context',c,*a,'-o','json'], capture_output=True, text=True).stdout)
rego = (S/'opa/crapi-policies/service_acl.rego').read_text()
for c in ('ctx-aws','ctx-openstack'):
    cms = k(c,'-n','crapi','get','cm')['items']; live = [m['data']['service_acl.rego'] for m in cms if 'service_acl.rego' in (m.get('data') or {})]
    out[c+' rego identical'] = [x.strip() == rego.strip() for x in live]
def norm(s):
    s = json.loads(json.dumps(s))
    for d in ('ingress','egress'):
        for r in s.get(d) or []: [p.setdefault('protocol','TCP') for p in r.get('ports', [])]
    return json.dumps(s, sort_keys=True)
n = d = 0
for f, c in (('aws-pod-segmentation','ctx-aws'),('aws-allow-list','ctx-aws'),('os-pod-segmentation','ctx-openstack'),('os-allow-list','ctx-openstack')):
    for x in yaml.safe_load_all((S/f'k8s/crapi/network-policies/{f}.yaml').read_text()):
        if not x: continue
        n += 1; l = k(c,'-n',x['metadata'].get('namespace','crapi'),'get','networkpolicy',x['metadata']['name'])
        if norm(x['spec']) != norm(l.get('spec', {})): d += 1; out.setdefault('netpol differs', []).append(x['metadata']['name'])
out['netpol compared'] = n; out['netpol differing from live'] = d
acl = re.findall(r'^  "(spiffe[^"]+)": \{\n(.*?)^  \},', rego, re.M | re.S); edges = [(a, b) for a, body in acl for b in re.findall(r'^    "(spiffe[^"]+)"', body, re.M)]; out['rego edges'] = len(edges); out['graph edges'] = len(g.get('edges', []))
np = {(x['metadata']['name']): x for x in k('ctx-aws','-n','crapi','get','networkpolicy')['items']}; al = []
for nme, x in np.items():
    t = (x['spec']['podSelector'].get('matchLabels') or {}).get('app')
    for r in x['spec'].get('ingress') or []:
        for f in r.get('from', []):
            a = ((f.get('podSelector') or {}).get('matchLabels') or {}).get('app')
            if a and t: al.append((a, t))
re_ = {(a.rsplit('/',1)[1], b.rsplit('/',1)[1]) for a, b in edges if '/aws/' in a and '/aws/' in b}; al = set(al)
out['aws pod edges: rego only'] = sorted(re_ - al); out['aws pod edges: netpol only'] = sorted(al - re_)
print(json.dumps(out, indent=1, default=str)); (ev('M2')/'live.json').write_text(json.dumps(out, indent=1, default=str))
