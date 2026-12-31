"""D1-D6 after the fix: per round caller/log agreement, official alert of the right subject, evidence record, mail. usage: z_analyze.py  (reads runs.jsonl item suffix z, watch.jsonl)"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import datetime, statistics as st, csv
iso = lambda s: datetime.datetime.fromisoformat(re.sub(r'(\.\d{6})\d*', r'\1', s).replace('Z','+00:00')).timestamp()
W = [json.loads(l) for l in open(E/'runs-raw/watch.jsonl')]; RUN = [json.loads(l) for l in open(E/'runs.jsonl')]
from dz import RULE
NAME = dict(D1='không có chứng chỉ', D2='chứng chỉ hết hạn', D3='thiết bị không đạt posture', D4='chưa OTP', D5a='gọi ngoài đồ thị, chặn ở L4', D5b='gọi ngoài đồ thị, đã mở L4', D5c='đúng dịch vụ, sai đường dẫn', D6='BFLA')
def pct(x, q): x = sorted(x); return round(x[min(len(x)-1, int(-(-q*len(x)//1))-1)], 1) if x else None
R_, E_, M_ = [w for w in W if w['kind']=='rule' and w['state'].startswith('Alerting') and w['activeAt']], [w for w in W if w['kind']=='evidence'], [w for w in W if w['kind']=='mail' and w['to']==['soc@ztlab.local']]; GM = [w for w in W if w['kind']=='mail' and w['to']==['soc-admin@ztlab.local']]
out, table = [], {}
for k, rule in RULE.items():
    for r in [r for r in RUN if r['item'] == k+'z']:
        a, b = r['start'], r['end']+240; s = r['subject']; sub = s if k in ('D1','D2','D3','D4','D6') else s+'-' if k == 'D5a' else 'spiffe://ztlab.local/aws/'+s
        key = lambda w: any(str(v) == sub if k in ('D3','D4','D6','D5b','D5c') else sub in str(v) for v in w['labels'].values())
        f = [w for w in R_ if rule.lower() in w['rule'].lower() and w['group'] != 'eval-refusals' and key(w) and a-1 < iso(w['activeAt']) < b]
        others = sorted({w['rule'][:60] for w in R_ if w['group'] not in ('incident-analyzer',) and key(w) and a-1 < iso(w['activeAt']) < b} - {w['rule'][:60] for w in f})
        # Grafana's own mail names the subject (labels); the analyzer's evidence mail does not, so it is matched to that mail by rule name and time (same notification)
        g = [w for w in GM if rule.lower() in w['subject'].lower() and any(sub in n for n in w['names']) and f and iso(f[0]['activeAt'])-1 < iso(w['created']) < b]
        c = iso(g[0]['created']) if g else None
        e = [w for w in E_ if c and rule.lower() in str(w.get('alert_name')).lower() and abs(iso(w['ts'])-c) < 10]
        m = [w for w in M_ if c and rule.lower() in w['subject'].lower() and abs(iso(w['created'])-c) < 10]
        t0 = r.get('t_first') or a; out.append(dict(item=k, round=r['round'], subject=s, blocked=r['blocked_caller'], logged=r['logged'], n=r['requests'], alerted=bool(f), rule=f[0]['rule'] if f else '', others='; '.join(others), named_mail=bool(g), evidence=bool(e), mailed=bool(m), since_prev=r.get('since_prev'),
            s_threshold=round(r['t_threshold']-t0,1) if r.get('t_threshold') else None, s_loki=round(r['t_loki_visible']-t0,1) if r.get('t_loki_visible') else None, s_rule=round(iso(f[0]['activeAt'])-t0,1) if f else None, s_analyzer=round(iso(e[0]['ts'])-t0,1) if e else None, s_named_mail=round(c-t0,1) if c else None, s_mail=round(iso(m[0]['created'])-t0,1) if m else None))
    x = [t for t in out if t['item'] == k]; n = sum(t['n'] for t in x)
    if not x: continue
    bl = sum(min(t['blocked'], t['logged']) for t in x); al = sum(t['alerted'] for t in x); ml = [t['s_mail'] for t in x if t['s_mail'] is not None]
    table[k] = dict(name=NAME[k], rounds=len(x), requests=n, blocked_caller=sum(t['blocked'] for t in x), blocked_confirmed=bl, ci=cp(bl, n), mismatched=[(t['round'], t['blocked'], t['logged']) for t in x if t['blocked'] != t['logged']], alerted=al, ci_alert=cp(al, len(x)), missed=[t['round'] for t in x if not t['alerted']], rules=sorted({t['rule'] for t in x if t['rule']}), other_rules=sorted({o for t in x for o in t['others'].split('; ') if o}), named_mail=sum(t['named_mail'] for t in x), mailed=len(ml), mail_median=round(st.median(ml),1) if ml else None, mail_p95=pct(ml,.95), mail_max=max(ml, default=None),
        stage_median={s: (round(st.median([t[s] for t in x if t[s] is not None]),1) if any(t[s] is not None for t in x) else None) for s in ('s_threshold','s_loki','s_rule','s_analyzer','s_named_mail','s_mail')})
for k, v in table.items(): print(k, json.dumps(v, ensure_ascii=False))
O = ev('G1-sau'); json.dump(table, open(O/'summary.json','w'), indent=1, ensure_ascii=False)
if out: w = csv.DictWriter(open(O/'rounds.csv','w'), out[0].keys()); w.writeheader(); w.writerows(out)
