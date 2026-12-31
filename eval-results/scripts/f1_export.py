"""F1/C5 from the exported pieces (read-only): inbound access-log lines vs OPA decisions joined on (request id, destination service); 6 decision fields; user identity. usage: f1_export.py <gaps dir> <piece>..."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import gzip, collections, base64
G = Path(sys.argv[1]); PS = sys.argv[2:]; HEALTH = {'/health','/ready','/identity/health_check','/metrics',''}
AUTHZ = {'waf','bff','crapi-web','crapi-community','crapi-workshop','crapi-identity','keycloak'}
C, J, M = collections.defaultdict(collections.Counter), collections.Counter(), collections.Counter(); per = {}
svc = lambda p: (p or '').rsplit('/',1)[-1]
for p in PS:
    dec, acc = set(), {}
    for l in gzip.open(G/p/'opa.jsonl.gz','rt'):
        r = json.loads(l); b = json.loads(r['line'])
        if 'input' not in b: continue
        x = b['input']['attributes']; h = x['request']['http']; hd = h.get('headers', {}); cl = r['labels']['cloud']
        if h['path'].split('?')[0] in HEALTH: C[(cl,'health')]['n'] += 1; continue
        k = C[(cl, 'cho phep' if b['result'] is True else 'tu choi')]; f = dict(src=x['source'].get('principal'), dst=x['destination'].get('principal'), path=h['path'], method=h['method'], decision=b.get('result') is not None, time=b.get('timestamp') or b.get('time'))
        k['n'] += 1; k['du_6'] += all(f.values()); [k.update({n: 1}) for n, v in f.items() if v]
        t = hd.get('x-access-token'); u = None
        if t and t.count('.') >= 2: q = t.split('.')[1]; u = json.loads(base64.urlsafe_b64decode(q+'='*(-len(q)%4))).get('preferred_username')
        k['user'] += bool(u); dec.add((hd.get('x-request-id'), svc(x['destination'].get('principal'))))
    for l in gzip.open(G/p/'envoy.jsonl.gz','rt'):
        r = json.loads(l); b = json.loads(r['line'])
        if r['labels'].get('direction') != 'inbound' or (b.get('path') or '').split('?')[0] in HEALTH: continue
        s = re.sub(r'-[a-z0-9]{6,10}-[a-z0-9]{5}$', '', r['labels'].get('pod',''))
        if s in AUTHZ: acc[(b.get('trace_id'), s)] = (r['labels']['cloud'], str(b.get('response_code')))
    hit = sum(k in dec for k in acc); per[p] = dict(access=len(acc), joined=hit, pct=round(100*hit/len(acc), 2) if acc else None)
    for k, (c, code) in acc.items(): J[(c,'tong')] += 1; J[(c,'ghep')] += k in dec; M[(c, k[1], code)] += k not in dec
    print(p, per[p], flush=True)
res = dict(pieces=per, decision={f'{a} {b}': dict(v) for (a, b), v in C.items()}, join={f'{a} {b}': v for (a, b), v in J.items()}, unmatched={str(k): v for k, v in M.most_common(10) if v}); print(json.dumps({k: v for k, v in res.items() if k != 'pieces'}, indent=1)); (ev('F1')/'export-join.json').write_text(json.dumps(res, indent=1)); (ev('C5')/'export-fields.json').write_text(json.dumps(res['decision'], indent=1))
