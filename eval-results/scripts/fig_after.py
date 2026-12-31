"""Figures of the fixed system, one real round each: kb2-tls-tuchoi, kb2-posture, kb2-stepup, kb2-bfla, kb2-dichuyenngang. The excerpt shown is saved in evidence/<item>-sau/."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from figs import *
import textwrap, collections
RUN = [json.loads(l) for l in open(E/'runs.jsonl')]; pick = lambda item, no=1: next(r for r in RUN if r['item'] == item+'z' and r['round'] == no)
S = lambda o: '\n'.join('  ' + w for w in textwrap.wrap(json.dumps(o, ensure_ascii=False), 104))
hhmm = lambda t: time.strftime('%H:%M:%S', time.gmtime(t))
def dl(d):
    x = d['input']['attributes']; h = x['request']['http']; r = d['result']; v = lambda p: (p or '').replace('spiffe://ztlab.local/', '')
    return dict(timestamp=d['timestamp'][:23]+'Z', x_request_id=h.get('headers', {}).get('x-request-id'), source=v(x['source'].get('principal')), destination=v(x['destination'].get('principal')), method=h['method'], path=h['path'], user=r.get('user'), allowed=r.get('allowed'), deny_reason=r.get('deny_reason'))
def out(name, item, body): (ev(item+'-sau')/'mot-dot.txt').write_text('\n'.join(body)); term(name, '\n'.join(body))
only = set(sys.argv[1:]); want = lambda k: not only or k in only
if want('tls'):
    b = []
    for k, t in (('D1', 'khong co chung chi'), ('D2', 'chung chi het han')):
        r = pick(k); l = r['sample'][0]; b += [f"# {k} dot 1 ({t}), {hhmm(r['start'])}-{hhmm(r['end'])} UTC: {r['blocked_caller']}/{r['requests']} bi tu choi, {r['logged']} dong log, {r['http_lines']} dong HTTP", S(dict(ben_goi=list(r['errors'])[0][:120])), '[log ingressgateway, edge_connection]', S(l), '']
    out('kb2-tls-tuchoi', 'D1', b[:-1])
for k, name, t in (('D3', 'kb2-posture', 'thiet bi posture khong dat, ghi bai cong dong'), ('D4', 'kb2-stepup', 'dat hang khi chua OTP'), ('D6', 'kb2-bfla', 'nguoi dung thuong goi endpoint quan tri')):
    if not want(name): continue
    r = pick(k); u = r['subject']; rows = r['rows']
    O = [json.loads(l) for _, l, _ in loki('{job="opa-decisions", opa_result="false"} |= "\\"user\\":\\"%s\\""' % u, r['start']-1, r['end']+5, limit=400)]; ids = [d['input']['attributes']['request']['http']['headers'].get('x-request-id') for d in O]
    A = [json.loads(l) for _, l, _ in loki('{job="bff-audit"} |= "%s"' % u, r['start']-1, r['end']+5)]; A = [a for a in A if a.get('decided_by')]
    b = [f"# {k} dot 1: {u}, {t}; {hhmm(r['start'])}-{hhmm(r['end'])} UTC"] + [f"  {hhmm(x['start'])} {x['method']:6} {x['path']}  ->  {x['status']} {(re.findall(r'"(?:reason|error)":"(\w+)"', x['reason']) or [''])[-1]}" for x in rows[:4]] + [f"  ... tong: {r['blocked_caller']}/{r['requests']} bi tu choi; {r['logged']} decision log; {r['bff_audit']} bff-audit", '', '[decision log OPA cua PDP]', S(dl(O[0])), '', '[bff-audit]', S({q: A[0].get(q) for q in ('timestamp','ts','time','event','username','method','path','reason','decided_by') if A[0].get(q) is not None})]
    out(name, k, b)
if want('lateral'):
    b = []
    a = pick('D5a'); X = [json.loads(l) for _, l, _ in loki('{job="envoy-access", namespace="crapi", pod=~"%s-.*"} |= "%s"' % (a['subject'], a['path']), a['start']-1, a['end']+5)]; X = [x for x in X if 'UF' in str(x.get('response_flags'))]
    b += [f"# D5a dot 1: {a['subject']} -> {a['target']} (khong co trong service graph), chan o L4", f"  ben goi: {a['caller']}; dong log co co UF: {a['logged']}/{a['requests']}", f"[access log sidecar ben goi, {a['subject']}]", S({k: X[0].get(k) for k in ('timestamp','trace_id','method','path','response_code','response_flags','upstream_cluster') if X[0].get(k) is not None}), '']
    for k, t in (('D5b', 'da mo tam NetworkPolicy, OPA chan o L7'), ('D5c', 'duoc phep o L4, sai duong dan')):
        try: r = pick(k)
        except StopIteration: continue
        O = [json.loads(l) for _, l, _ in loki('{job="opa-decisions", opa_result="false", source_principal="spiffe://ztlab.local/aws/%s"}' % r['subject'], r['start']-1, r['end']+5, limit=400)]; O = [d for d in O if d['input']['attributes']['request']['http']['path'] == r['path']]
        b += [f"# {k} dot 1: {r['subject']} -> {r['target']}, {t}", f"  ben goi: {r['caller']}; decision log tu choi: {r['logged']}/{r['requests']}", '[decision log OPA]', S({q: v for q, v in dl(O[0]).items() if v is not None}), '']
    out('kb2-dichuyenngang', 'D5', b[:-1])
