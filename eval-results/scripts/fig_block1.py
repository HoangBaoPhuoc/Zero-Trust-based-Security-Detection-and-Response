import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from figs import *
import textwrap
F = E/'figures'; L = lambda p: rd(p).split('\n')
def pick(lines, keep): return '\n'.join(l for l in lines if any(k in l for k in keep))
S = lambda s: s.replace('spiffe://ztlab.local/', '…/')
# A1, A2: nodes + main pods (columns cut to namespace/name/status/node)
for a, b, name, drop in (('A1','B1','kb1-openstack',('svclb','coredns','local-path','metrics-server','promtail','traefik')), ('A2','B2','kb1-aws',('svclb','coredns','local-path','metrics-server','promtail','gatekeeper','traefik','posture'))):
    n = L(f'{a}/raw.txt'); p = [l for l in L(f'{b}/raw.txt')[len(n)-1:] if l.strip()]; i = next(k for k, l in enumerate(p) if 'field-selector=status.phase=Running' in l); j = next((k for k, l in enumerate(p) if 'phase!=Running' in l), len(p))
    body = [l for l in p[i:j] if not any(d in l for d in drop)]; term(name, '\n'.join([x for x in n if x.strip()] + [''] + [re.sub(r' {3,}', '   ', l) if l.startswith('$') else l for l in body][:19]))
term('kb1-wg', rd('A3/raw.txt')); 
t = L('A4/raw.txt'); term('kb1-traefik', '\n'.join(l for l in t if l.strip())[:2600])
term('kb1-spire', '\n'.join(l for l in L('A8/raw.txt')[:22]))
term('kb1-keycloak', '\n'.join(l for l in L('A7/raw.txt') if l.strip()))
T = json.loads(rd('B4/trace.json'))
o = T['B4_opa'][-1]; term('kb1-opa', '\n'.join(L('A9/raw.txt')[:18]) + '\n# mot dong decision log (rut gon truong)\n' + '\n'.join(textwrap.wrap(json.dumps(o), 108)[:4]))
def hops(k):
    r = [f"# {T[k]['method']} {T[k]['path']} -> HTTP {T[k]['status']}, x-request-id {T[k+'_hops'][0]['trace_id']}", f"{'thoi gian (UTC)':14}{'sidecar ghi log':26}{'chieu':10}{'ma':5}{'ms':>6}  danh tinh ben goi (mTLS)"]
    for h in T[k+'_hops']: r.append(f"{h['timestamp'][11:23]:14}{h['hop']:26}{h['upstream_cluster'].split('|')[0]:10}{h['response_code']:<5}{h['response_time']:>6}  {h['svid'] or '-'}")
    r.append(''); r.append('# quyet dinh cua OPA tren cung ma yeu cau'); r += [f"{x['src']} -> {x['dst']}  allowed={x['result']['allowed']}" for x in T[k+'_opa']]; return '\n'.join(r)
term('kb2-dinh-tuyen', hops('B4')); term('kb2-lien-cloud', hops('B3') + '\n\n' + '\n'.join(l for l in L('A3/raw.txt') if 'handshake' in l or 'transfer' in l or l.startswith('[')))
term('kb2-token', '# token truy cap BFF gan cho chang trong (X-Access-Token), phan claims da giai ma, chu ky ****\n' + json.dumps(json.loads(rd('C1/claims.json')), indent=2))
lg = T['login']; term('kb2-thietbi-hople', '# dang nhap bang chung chi test-compliant\n' + '\n'.join(textwrap.wrap(json.dumps({k: lg[k] for k in ('event','username','acr','device_id','device_posture','device_trust')}), 108)) + '\n\n' + '\n'.join(f"{T[k]['method']} {T[k]['path']} -> HTTP {T[k]['status']}  {T[k]['body'][:60]}" for k in ('C3_read','C3_write')))
term('kb2-mtls', '\n'.join(l for l in L('C4/raw.txt') if l.strip() and not l.startswith(('pod','networkpolicy'))) + '\n# sidecar cua crapi-workshop ghi nhan (NR = khong co bo loc nao chap nhan ket noi khong ma hoa)\n' + '\n'.join(textwrap.wrap(L('C4/proxy-log.txt')[0], 108)))
r1 = [json.loads(l) for l in open(E/'runs.jsonl')]
term('kb2-tls-tuchoi', '\n'.join(f"# {k}: 20 dot x 10 lan bat tay, {sum(x['blocked_caller'] for x in r1 if x['item']==k)}/{sum(x['requests'] for x in r1 if x['item']==k)} bi tu choi\n" + next(iter(next(x for x in r1 if x['item']==k)['errors'])) for k in ('D1','D2')) + '\n# so dong access log cua gateway, WAF, BFF mang cac yeu cau nay: 0')
im = Image.open(F/'_graf-crapi-attack-surface.png'); im.save(F/'kb1-obs.png'); Image.open(F/'_crapi.png').crop((0,0,1700,1000)).save(F/'_crapi-login.png')
for f in F.glob('_graf*'): f.unlink()
for f in F.glob('_kc*'): f.unlink()
print(sorted(x.name for x in F.iterdir()))
