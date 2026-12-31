"""D/G1/G2: per round join of requests, bff-audit, rule firing, analyzer evidence and mail."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import datetime, statistics as st, csv
iso = lambda s: datetime.datetime.fromisoformat(re.sub(r'(\.\d{6})\d*', r'\1', s).replace('Z','+00:00')).timestamp()
W = [json.loads(l) for l in open(E/'runs-raw/watch.jsonl')]; RUN = [json.loads(l) for l in open(E/'runs.jsonl')]
RULE = {'D3':'Tru cot Thiet bi - bi tu choi lap lai','D4':'Tru cot Danh tinh - bi tu choi lap lai','D6':'Tru cot Ung dung - BFLA lap lai','D5a':'Tru cot Mang - goi ngoai do thi dich vu','D5b':'Tru cot Mang - goi ngoai do thi dich vu'}
def pct(x, q): x = sorted(x); return round(x[min(len(x)-1, int(-(-q*len(x)//1))-1)], 1) if x else None
out, table = [], {}
for k, rule in RULE.items():
    for r in [r for r in RUN if r['item'] == k]:
        a, b = r['start'], r['end'] + 240; sub = r['subject'] if k[:2] != 'D5' else 'spiffe://ztlab.local/aws/' + r['subject']
        f = [w for w in W if w['kind'] == 'rule' and w['rule'] == rule and w['state'].startswith('Alerting') and sub in (w['labels'].get('username'), w['labels'].get('source_principal')) and w['activeAt'] and a - 1 < iso(w['activeAt']) < b]
        ev_ = [w for w in W if w['kind'] == 'evidence' and w['alert_name'] == rule and w['summary'].endswith(sub) and a < iso(w['ts']) < b]
        m = [w for w in W if ev_ and w['kind'] == 'mail' and w['to'] == ['soc@ztlab.local'] and rule in w['subject'] and sub in w['names'] and -.5 < iso(w['created']) - iso(ev_[0]['ts']) < 10]   # the mail of that very evidence record
        t0 = r.get('t_first') or a; t = dict(item=k, round=r['round'], subject=r['subject'], blocked=r['blocked_caller'], logged=r.get('logged', r.get('opa_denied')), n=r['requests'], alerted=bool(f), evidence=bool(ev_), mailed=bool(m), s_threshold=round(r['t_threshold']-t0, 1) if 't_threshold' in r else None,
            s_loki=round(r['t_loki_visible']-t0, 1) if 't_loki_visible' in r else None, s_rule=round(iso(f[0]['activeAt'])-t0, 1) if f else None, s_analyzer=round(iso(ev_[0]['ts'])-t0, 1) if ev_ else None, s_mail=round(iso(m[0]['created'])-t0, 1) if m else None); out.append(t)
    x = [t for t in out if t['item'] == k]; n = sum(t['n'] for t in x)
    if not x: continue
    bl = sum(min(t['blocked'], t['logged']) for t in x); al = sum(t['alerted'] for t in x); ml = [t['s_mail'] for t in x if t['s_mail'] is not None]
    table[k] = dict(rounds=len(x), requests=n, blocked_confirmed=bl, ci=cp(bl, n), mismatched=[(t['round'], t['blocked'], t['logged']) for t in x if t['blocked'] != t['logged']], alerted=al, ci_alert=cp(al, len(x)), mailed=len(ml), mail_median=st.median(ml) if ml else None, mail_p95=pct(ml, .95), mail_max=max(ml, default=None),
        stage_median={s: (st.median([t[s] for t in x if t[s] is not None]) if any(t[s] is not None for t in x) else None) for s in ('s_threshold','s_loki','s_rule','s_analyzer','s_mail')})
for k, v in table.items(): print(k, json.dumps(v))
O = ev('G1'); json.dump(table, open(O/'summary.json','w'), indent=1); w = csv.DictWriter(open(O/'rounds.csv','w'), out[0].keys()); w.writeheader(); w.writerows(out)
