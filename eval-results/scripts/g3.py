"""G3 live 24 h, counted by evidence/G3/QUY-TAC.md.  usage: g3.py minutes <start> <end> (cached per hour, prints valid hours) | g3.py report <start> <end>"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections, datetime
O = ev('G3'); T0, T1 = float(sys.argv[2]), float(sys.argv[3]); HEALTH = ('Health Check', 'Silent', 'Incident Analyzer')
iso = lambda s: datetime.datetime.fromisoformat(re.sub(r'(\.\d{6})\d*', r'\1', s).replace('Z', '+00:00')).timestamp(); hm = lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%d/%m %H:%M')
def metric(q, a, b): return json.load(urllib.request.urlopen(LOKI+'/loki/api/v1/query_range?'+urllib.parse.urlencode(dict(query=q, start=int(a*1e9), end=int(b*1e9), step='60')), timeout=180))['data']['result']
Q = {'aws': 'sum(count_over_time({job="envoy-access",cloud="aws"}[1m]))', 'openstack': 'sum(count_over_time({job="envoy-access",cloud="openstack"}[1m]))',
     'edge': 'sum(count_over_time({job="envoy-access",cloud="aws",namespace="crapi",pod=~"waf-.*"} |= "inbound|" [1m]))', 'edge5xx': 'sum(count_over_time({job="envoy-access",cloud="aws",namespace="crapi",pod=~"waf-.*"} |= "inbound|" |~ "\\"response_code\\": ?\\"?5[0-9][0-9]" [1m]))'}
def minutes():
    """one row per minute that ENDS at t; full hours are cached"""
    M = {}
    for h in range(int(T0//3600), int(T1//3600)+1):
        f = O/'phut'/f'{h}.json'; f.parent.mkdir(exist_ok=True)
        if f.exists(): M.update({int(k): v for k, v in json.load(open(f)).items()}); continue
        a, b = h*3600+60, min((h+1)*3600, time.time()-60)
        if b < a: continue
        r = {t: dict(aws=0, openstack=0, edge=0, edge5xx=0) for t in range(int(a), int(b)+1, 60)}
        for k, q_ in Q.items():
            for s in metric(q_, a, b):
                for t, v in s['values']:
                    if int(t) in r: r[int(t)][k] = int(float(v))
        if b == (h+1)*3600: json.dump(r, open(f, 'w'))
        M.update(r); time.sleep(1)
    return {t: v for t, v in sorted(M.items()) if T0 < t <= T1}
def bad(M):
    B = {t: r for t, v in M.items() for r in [('không có log AWS' if not v['aws'] else 'không có log OpenStack' if not v['openstack'] else '5xx trên 5%' if v['edge'] and v['edge5xx'] > .05*v['edge'] else None)] if r}
    seen = sorted(json.loads(l)['t'] for l in open(E/'runs-raw/watch-alive.txt')) if (E/'runs-raw/watch-alive.txt').exists() else []
    # the heartbeat goes on while Grafana cannot be read; the recorder is then blind, so such beats do not count as recording (rule 3: recorder stopped > 60 s). Added 25/12 10:40 UTC, before any scoring
    err = sorted(w['t'] for w in map(json.loads, open(E/'runs-raw/watch.jsonl')) if w['kind'] == 'err' and w.get('src') == 'grafana'); import bisect
    blind = lambda t: (lambda i: i < len(err) and err[i] <= t+3)(bisect.bisect_left(err, t-10)); seen = [t for t in seen if not blind(t)]
    for a, b in zip(seen, seen[1:]):
        if b-a > 60: B.update({t: 'bộ ghi cảnh báo ngừng' for t in M if a < t < b+60 and t not in B})
    iv = []
    for t in sorted(B):
        if iv and t-60 <= iv[-1][1]: iv[-1][1] = t+300; iv[-1][2].add(B[t])
        else: iv.append([t-60, t+300, {B[t]}])
    return [(a, b, '; '.join(sorted(r))) for a, b, r in iv]
M = minutes(); IV = bad(M); inside = lambda t: T0 <= t <= T1 and not any(a <= t <= b for a, b, _ in IV); lost = sum(min(b, T1)-max(a, T0) for a, b, _ in IV); H = (T1-T0-lost)/3600
print('hours', round((T1-T0)/3600, 3), 'valid', round(H, 3), 'excluded', [(hm(a), hm(b), r) for a, b, r in IV])
if sys.argv[1] == 'report':
    W = [json.loads(l) for l in open(E/'runs-raw/watch.jsonl')]; R = {}
    for w in W:
        if w['kind'] == 'rule' and w['state'].startswith('Alerting') and w.get('activeAt') and inside(iso(w['activeAt'])): R[(w['rule'], json.dumps(w['labels'], sort_keys=True), w['activeAt'])] = w
    subj = lambda l: next((l[k] for k in ('user', 'username', 'source_principal', 'pod', 'tls_failure') if l.get(k)), '-')
    A = [dict(at=w['activeAt'], rule=w['rule'], subject=subj(w['labels']), health=any(h in w['rule'] for h in HEALTH)) for w in R.values()]; A.sort(key=lambda a: a['at'])
    sec = [a for a in A if not a['health']]; mail = sum(1 for w in W if w['kind'] == 'mail' and not w.get('boot') and inside(iso(w['created'])) and w['to'] == ['soc@ztlab.local'])
    den = collections.Counter(); hour = T0
    while hour < T1:          # denials of a real user, by reason and user
        for _, l, _ in loki('{job="opa-decisions", opa_result="false"}', hour, min(hour+3600, T1), limit=800):
            d = json.loads(l); r = d.get('result') or {}; t = iso(d['timestamp'])
            if inside(t): den[(r.get('deny_reason') or '?', r.get('user') or '-')] += 1
        hour += 3600
    ml = {}
    for n in ('final-xgb', 'h7'):
        f = O/f'ml-{n}.json'
        if f.exists(): d = json.load(open(f)); x = [a for a in d['alerts'] if inside(a[0]) and inside(a[0]-300)]; ml[n] = dict(alerts=x, false_alerts=len(x), per_day=round(24*len(x)/H, 2), thr=d['thr'], k=d['k'], users=dict(collections.Counter(a[1] for a in x)))
    # context, not a new way of counting: the denied-but-legitimate traffic comes from four accounts of its own (rule 1 of QUY-TAC.md), so its amount is an assumption of the evaluation
    N2 = {'victim13','victim14','victim15','testuser02'}; ep = [x for x in map(json.loads, open(E/'runs-raw/bg-khoi4/n2/runs.jsonl')) if inside(iso(x['t_start']))]
    grp = lambda a: 'bốn tài khoản của N2' if a['subject'] in N2 else '12 người dùng thường' if re.match(r'victim(0\d|1[0-2])$', a['subject']) else 'dịch vụ '+a['subject']
    by = collections.Counter(a['rule'] for a in sec); edge = sum(v['edge'] for t, v in M.items() if inside(t))
    res = dict(start=T0, end=T1, hours=round((T1-T0)/3600, 3), valid_hours=round(H, 3), excluded=[dict(start=a, end=b, reason=r) for a, b, r in IV], requests=edge, requests_per_hour=round(edge/H, 1), rule_false_alerts=len(sec), rule_per_day=round(24*len(sec)/H, 2), by_rule=dict(by), by_group=dict(collections.Counter(grp(a) for a in sec)), n2_episodes=dict(collections.Counter(x['noise_type'] for x in ep)), n2_episodes_per_hour=round(len(ep)/H, 2), by_rule_subject={f'{r} | {s}': n for (r, s), n in collections.Counter((a['rule'], a['subject']) for a in sec).items()}, health_alerts=dict(collections.Counter(a['rule'] for a in A if a['health'])), evidence_mails=mail,
        denials=sum(den.values()), denials_by_reason=dict(sum((collections.Counter({k[0]: v}) for k, v in den.items()), collections.Counter())), denials_by_user=dict(sum((collections.Counter({k[1]: v}) for k, v in den.items()), collections.Counter())), ml=ml, alerts=A)
    json.dump(res, open(O/'summary.json', 'w'), indent=1, ensure_ascii=False); print(json.dumps({k: v for k, v in res.items() if k != 'alerts'}, indent=1, ensure_ascii=False))
