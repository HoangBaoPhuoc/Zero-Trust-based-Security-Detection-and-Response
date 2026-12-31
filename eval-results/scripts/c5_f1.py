"""C5: completeness of the OPA decision log over one hour; F1: join of the access log with the decision log. usage: c5_f1.py <hour start epoch>"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections, base64
a = float(sys.argv[1]); b = a + 3600; C = collections.defaultdict(collections.Counter); ids, acc = {}, {}
for c in ('aws','openstack'):
    for t in range(int(a), int(b), 300):
        for ns, l, s in loki('{job="opa-decisions", cloud="%s", opa_result=~".+"}' % c, t, t+300-1e-6):
            d = json.loads(l); x = d['input']['attributes']; h = x['request']['http']; hd = h.get('headers', {}); res = d['result']; al = res['allowed'] if isinstance(res, dict) else bool(res)
            if h['path'].split('?')[0] in ('/health','/ready','/identity/health_check','/metrics'): C[(c, 'health')]['n'] += 1; continue
            k = C[(c, 'cho phep' if al else 'tu choi')]; f = dict(src=x['source'].get('principal'), dst=x['destination'].get('principal'), path=h['path'], method=h['method'], decision='allowed' in res if isinstance(res, dict) else True, time=d.get('timestamp') or d.get('time'))
            k['n'] += 1; [k.update({n: 1}) for n, v in f.items() if v]; k['du_6'] += all(f.values()); user = None
            tok = hd.get('x-access-token')
            if tok:
                p = tok.split('.')[1]; user = json.loads(base64.urlsafe_b64decode(p + '='*(-len(p) % 4))).get('preferred_username')
            k['user'] += bool(user); ids[(hd.get('x-request-id'), x['destination'].get('principal'))] = 1
        for ns, l, s in loki('{job="envoy-access", cloud="%s", direction="inbound"}' % c, t, t+300-1e-6):
            d = json.loads(l)
            if (d.get('path') or '').split('?')[0] in ('/health','/ready','/identity/health_check','/metrics','') or s.get('service_name') in ('opa',): continue
            acc[(d['trace_id'], s['service_name'])] = (c, d['response_code'])
svc = lambda p: (p or '').rsplit('/', 1)[-1]; o = {(r, svc(p)) for r, p in ids}
j = collections.Counter(); miss = collections.Counter()
for (r, s), (c, code) in acc.items(): j[(c, 'tong')] += 1; hit = (r, s) in o; j[(c, 'ghep')] += hit; miss[(c, s, code)] += not hit
res = dict(hour_start=a, decision={f'{c} {k}': dict(v) for (c, k), v in C.items()}, join={f'{c} {k}': v for (c, k), v in j.items()}, unmatched={str(k): v for k, v in miss.most_common(8) if v})
print(json.dumps(res, indent=1)); json.dump(res, open(ev('C5')/f'hour-{int(a)}.json', 'w'), indent=1); json.dump(res, open(ev('F1')/f'join-{int(a)}.json', 'w'), indent=1)
