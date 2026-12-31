"""F4 / final comparison of two snapshots (snapshot.sh). Classes: natural change of Kubernetes, deliberate step of section 4, evaluation object, unexplained. usage: k8s_compare.py <before> <after> [--write]"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections, hashlib
try: import yaml; from yaml import CSafeLoader as L
except ImportError: from yaml import SafeLoader as L
B, A = Path(sys.argv[1]), Path(sys.argv[2])
NAT = re.compile(r'^(pods|replicasets|jobs|endpoints|endpointslices|leases|controllerrevisions|events|nodes|csinodes|certificatesigningrequests|podmetrics|nodemetrics|constraintpodstatuses|constrainttemplatepodstatuses|serviceaccounts/token|flowschemas|prioritylevelconfigurations|wgpolicy)\b')
# what the steps of section 4 are allowed to touch (resource, namespace, name pattern) -> step
STEP = [(r'^networkpolicies', 'crapi', r'.', '4.4 / 4.5 NetworkPolicy'), (r'^networkpolicies', 'identity', r'.', '4.5 NetworkPolicy'), (r'^configmaps', 'crapi', r'opa', '4.2 / 4.6 chính sách OPA'), (r'^deployments', 'crapi', r'^(opa-server|bff)$', '4.2 / 4.6 OPA, BFF'), (r'^(configmaps|daemonsets|deployments|statefulsets|services|persistentvolumeclaims|clusterroles|serviceaccounts)', 'plg-stack', r'.', '4.1 / 4.6 / 4.8 Promtail, Loki, Grafana, incident-analyzer'),
        (r'^(persistentvolumes)', '-', r'.', 'ổ của plg-stack'), (r'^envoyfilters', 'istio-system', r'.', '4.3 log bắt tay TLS'), (r'^telemetries', '', r'.', '4.3 log bắt tay TLS'), (r'^(services|configmaps|deployments)', 'istio-system', r'.', '4.3 log bắt tay TLS'), (r'^cronjobs', 'crapi', r'.', '4.x CronJob')]
def tsv(d, c): return {tuple(x[:3]): x for x in (l.rstrip('\n').split('\t') for l in open(d/f'{c}.objects.tsv')) if len(x) >= 6}
STRIP = ('resourceVersion','uid','generation','creationTimestamp','managedFields','selfLink'); ANN = ('deployment.kubernetes.io/revision','kubectl.kubernetes.io/last-applied-configuration','kubectl.kubernetes.io/restartedAt')
def body(d, c):
    o = {}
    for i in (yaml.load(open(d/f'{c}.objects.yaml'), L) or {}).get('items', []):
        m = {k: v for k, v in i['metadata'].items() if k not in STRIP}; m['annotations'] = {k: v for k, v in (m.get('annotations') or {}).items() if k not in ANN and 'leader' not in k}
        x = {k: v for k, v in i.items() if k not in ('status','metadata','apiVersion')}; x['metadata'] = m; o[(i['kind'].lower(), m.get('namespace', '-'), m['name'])] = hashlib.sha256(json.dumps(x, sort_keys=True, default=str).encode()).hexdigest()
    return o
KIND = lambda r: re.sub('policies$', 'policy', r.split('.')[0]) if r.split('.')[0].endswith('policies') else r.split('.')[0].rstrip('s')
R = []
for c in ('ctx-aws', 'ctx-openstack'):
    b, a, hb, ha = tsv(B, c), tsv(A, c), body(B, c), body(A, c); sb, sa = [{tuple(l.split('\t')[:2]): l.rstrip().split('\t')[-1] for l in open(d/f'{c}.secrets.tsv')} for d in (B, A)]
    for k in sorted(set(a) | set(b)):
        r, ns, n = k; w = 'thêm' if k not in b else 'mất' if k not in a else None
        if not w:
            h = (KIND(r), ns, n); s = (ns, n)
            if r == 'secrets': w = 'đổi' if sb.get(s) != sa.get(s) else None
            elif h in hb or h in ha: w = 'đổi' if hb.get(h) != ha.get(h) else None
            else: w = 'đổi' if a[k][3] != b[k][3] or a[k][5] != b[k][5] else None          # recreated or new generation
        if not w: continue
        cls = 'tự nhiên' if NAT.match(r) or n.startswith(('sh.helm.release', 'kube-root-ca')) and w != 'đổi' else 'eval' if ns == 'eval-bench' or n == 'eval-bench' or n.startswith('eval-') else next((s for p, q, m, s in STEP if re.match(p, r) and (not q or q == ns) and re.search(m, n)), 'chưa rõ')
        R.append(dict(cluster=c[4:], resource=r.split('.')[0], ns=ns, name=n, change=w, cls=cls))
C = collections.Counter((x['cluster'], x['cls'] if x['cls'] in ('tự nhiên','eval','chưa rõ') else 'bước ở mục 4', x['change']) for x in R)
for k, v in sorted(C.items()): print(*k, v)
print('-- bước ở mục 4'); [print(' ', x['cluster'], x['resource'], x['ns']+'/'+x['name'], x['change'], '|', x['cls']) for x in R if x['cls'] not in ('tự nhiên','eval','chưa rõ')]
print('-- chưa rõ'); [print(' ', x['cluster'], x['resource'], x['ns']+'/'+x['name'], x['change']) for x in R if x['cls'] == 'chưa rõ']
if '--write' in sys.argv: ev('F4').joinpath('k8s-doichieu-chi-tiet.json').write_text(json.dumps(R, indent=0, ensure_ascii=False)); print('written')
