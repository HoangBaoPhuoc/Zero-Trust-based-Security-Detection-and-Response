"""C5: decision-log completeness, read straight from the OPA containers (raw lines, last hour), split by cluster and outcome."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections, base64, datetime
C = collections.defaultdict(collections.Counter); span = {}; ex = {}; order = collections.Counter()
for c in ('ctx-aws','ctx-openstack'):
    for pod in subprocess.run(['kubectl','--context',c,'-n','crapi','get','pod','-l','app=opa','-o','name'], capture_output=True, text=True).stdout.split():
        for l in subprocess.run(['kubectl','--context',c,'-n','crapi','logs',pod,'-c','opa','--since=1h'], capture_output=True, text=True).stdout.splitlines():
            if '"decision_id"' not in l: continue
            d = json.loads(l); x = d['input']['attributes']; h = x['request']['http']; hd = h.get('headers', {}); res = d.get('result'); ts = d.get('timestamp') or d.get('time'); s = span.setdefault(pod, [ts, ts]); s[0] = min(s[0], ts); s[1] = max(s[1], ts)
            if h['path'].split('?')[0] in ('/health','/ready','/metrics','/identity/health_check'): C[(c, 'kiem tra suc khoe')]['n'] += 1; continue
            if isinstance(res, dict): order[','.join(re.findall(r'"(\w+)":', l[l.index('"result":{')+9:].split('}')[0]))] += 1
            al = res.get('allowed') if isinstance(res, dict) else res; k = C[(c, 'cho phep' if al else 'tu choi')]
            f = dict(ben_goi=x['source'].get('principal'), dich=x['destination'].get('principal'), tai_nguyen=h['path'], hanh_dong=h['method'], quyet_dinh=al is not None, thoi_diem=ts); k['n'] += 1; [k.update({n: 1}) for n, v in f.items() if v]; k['du_ca_6'] += all(f.values())
            t = hd.get('x-access-token'); u = None
            if t: p = t.split('.')[1]; u = json.loads(base64.urlsafe_b64decode(p + '='*(-len(p) % 4))).get('preferred_username')
            k['co_nguoi_dung'] += bool(u); k['bff_goi'] += f['ben_goi'] == 'spiffe://ztlab.local/aws/bff'; k['bff_co_nguoi_dung'] += bool(u) and f['ben_goi'] == 'spiffe://ztlab.local/aws/bff'
            if not al and 'ex' not in ex: ex['ex'] = mask(l)
r = dict(taken=time.strftime('%FT%TZ', time.gmtime()), span=span, groups={' / '.join(k): dict(v) for k, v in C.items()}, distinct_key_orders=len(order))
print(json.dumps(r, indent=0)); json.dump(r, open(ev('C5')/'completeness.json','w'), indent=1); (ev('C5')/'denied-example.json').write_text(ex.get('ex',''))
