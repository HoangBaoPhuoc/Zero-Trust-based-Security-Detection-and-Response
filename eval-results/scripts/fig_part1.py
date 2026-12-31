"""Figures for the finished part: kb2-openstack, kb2-aws, kb2-svid, kb2-bola (from evidence files only)."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from figs import *
import gzip, datetime, textwrap, collections
L = lambda p: rd(p).split('\n')
sq = lambda l: re.sub(r' {3,}', '   ', l)
def pods(src, name, keep, foot):
    t = L(src); hd = [l for l in t if l.startswith('$')]; no = [l for l in t if re.search(r'v1\.29\.3', l)]; pd = [l for l in t if ' Running ' in l]; bad = [l for l in t if ' Failed ' in l]
    k = [l for l in pd if any(x in l for x in keep)]
    term(name, '\n'.join([hd[0], t[1]] + no + ['', re.sub(r' {2,}', ' ', hd[1]), f'# {len(pd)} pod Running, {len(bad)} pod Failed cu cua CronJob; trich {len(k)} pod'] + [l for l in k][:16] + [''] + foot))
pods('B1/raw.txt', 'kb2-openstack', ('keycloak','openldap','crapi-identity','postgresdb','spire-server','istiod','opa-server','promtail'), ['# Keycloak, OpenLDAP, crapi-identity, PostgreSQL chi co tren cum nay'])
pods('B2/raw.txt', 'kb2-aws', ('ingressgateway','waf','bff','crapi-','mongodb','redis','opa-server','vault-0','loki','grafana','incident'), ['# kho du lieu tren AWS: MongoDB (bai cong dong, co email), Redis (phien, co email)'])
C = [json.loads(l) for l in open(EV/'C2/certs.jsonl')]; Q = [json.loads(l) for l in open(EV/'C2/requests.jsonl')]; T0 = Q[0]['t']; iso = lambda s: datetime.datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp()
P = {}
for c in C: P.setdefault((c['ctx'][4:], re.sub(r'^pod/', '', c['pod'])), {})[c['serial']] = c
fig, (a, b) = plt.subplots(2, 1, figsize=(6.3, 5.2), sharex=True, gridspec_kw=dict(height_ratios=[3, 1.3]))
for i, ((c, p), s) in enumerate(sorted(P.items())):
    x = sorted(iso(v['valid_from']) for v in s.values()); end = Q[-1]['t']; e = [max(v, T0) for v in x] + [end]
    for j in range(len(x)): a.barh(i, (e[j+1]-e[j])/60, left=(e[j]-T0)/60, height=.62, color='#4a78b5' if j == 0 else '#d9e3f0', edgecolor='#222', lw=.5, hatch='' if j == 0 else '//')
a.set_yticks(range(len(P)), [f"{re.sub(r'-[a-z0-9]{8,10}-[a-z0-9]{5}$', '', p)} ({c})" for (c, p) in sorted(P)], fontsize=7); a.set_title(f'Đậm: chứng chỉ cũ. Gạch chéo: chứng chỉ mới sau khi gia hạn (n = {len(P)} pod)', fontsize=8.5); a.grid(axis='y', alpha=0)
m = collections.Counter(int((q['t']-T0)//60) for q in Q); ok = collections.Counter(int((q['t']-T0)//60) for q in Q if q['status'] == 200)
b.plot(sorted(m), [100*ok[k]/m[k] for k in sorted(m)], color='#222', lw=1.2); b.set_ylim(0, 105); b.set_ylabel('HTTP 200 (%)'); b.set_xlabel(f'Phút kể từ 06:01 UTC ngày 23/12/2026 (n = {len(Q)} yêu cầu, 1 yêu cầu/giây)'); save(fig, 'kb2-svid')
# D7: one BOLA request, access log + decision log with the same request id
U = json.load(open(E/'runs-raw/bg-block1/attacks-supp/plan.json'))['units']; u0 = next(u for u in U if u['unit_id'] == 'D7U010'); hit = None
for g in sorted((E/'runs-raw/bg-block1/gaps').iterdir()):
    D = {}
    for l in gzip.open(g/'opa.jsonl.gz', 'rt'):
        r = json.loads(l); d = json.loads(r['line'])
        if 'input' not in d: continue
        v = d.get('object_authz_v6') or {}; x = d['input']['attributes']; t = x['request']['http'].get('headers', {}); 
        if v.get('object_verdict') == 'foreign' and u0['start'] < iso(d['timestamp'][:19]+'Z') < u0['end']: D[t.get('x-request-id')] = (d, v, r['labels'])
    if not D: continue
    for l in gzip.open(g/'envoy.jsonl.gz', 'rt'):
        r = json.loads(l); e = json.loads(r['line'])
        if e.get('trace_id') in D and r['labels'].get('direction') == 'inbound' and 'crapi-identity' in r['labels'].get('pod', ''): hit = (e, r['labels'], D[e['trace_id']]); break
    if hit: break
e, lb, (d, v, _) = hit; x = d['input']['attributes']; h = x['request']['http']
import base64; tk = h['headers'].get('x-access-token', '').split('.'); cl = json.loads(base64.urlsafe_b64decode(tk[1] + '==')) if len(tk) > 1 else {}
S = lambda o: '\n'.join('  ' + w for w in textwrap.wrap(json.dumps(o, ensure_ascii=False), 104))
body = [f"# D7, dot D7U010 ({u0['variant_group'].split(':')[1]}): {u0['actor']} doc xe cua nguoi khac", '', f"[access log Envoy, {lb['pod'].split('-')[0]}-{lb['pod'].split('-')[1]}, cum {lb['cloud']}]", S({k: e.get(k) for k in ('timestamp','trace_id','method','path','response_code','response_flags','svid')}), '',
        '[decision log OPA, cung ma yeu cau]', S(dict(timestamp=d['timestamp'], x_request_id=h['headers'].get('x-request-id'), source=x['source'].get('principal'), destination=x['destination'].get('principal'), method=h['method'], path=h['path'], user=cl.get('preferred_username'), allowed=d['result'], object_verdict=v.get('object_verdict'))), '',
        '# he thong cho qua (200): cac tru cot khong xet quyen so huu doi tuong; object_verdict chi de ghi nhan']
(ev('D7')/'mot-yeu-cau.txt').write_text('\n'.join(body)); term('kb2-bola', '\n'.join(body))
