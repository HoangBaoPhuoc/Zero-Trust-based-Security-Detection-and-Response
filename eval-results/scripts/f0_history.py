"""F0.3: refusals of legitimate users in the exported logs, and false alerts per day for each threshold (5-minute window per subject)."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import gzip, glob, collections, datetime
EVS = {'device_trust_denied': 'Thiet bi', 'step_up_required': 'Danh tinh', 'rbac_denied': 'Ung dung'}
def ts(s): return datetime.datetime.strptime(s, '%Y%m%dT%H%MZ').replace(tzinfo=datetime.timezone.utc).timestamp()
def rows(f):
    for l in gzip.open(f, 'rt'):
        try: d = json.loads(l)
        except Exception: continue
        for _ in range(3):
            if isinstance(d, dict) and 'event' not in d:
                x = d.get('line') or d.get('raw') or d.get('record') or d.get('body')
                d = json.loads(x) if isinstance(x, str) and x.startswith('{') else (x or d)
        yield d
out = {}
for camp in ('campaign-h6-20261216T1506Z', 'campaign-h7-20261222T0133Z'):
    hours, n, ev_, net = 0, 0, [], collections.Counter()
    for g in sorted(glob.glob(str(R/'results'/camp/'gaps/*'))):
        a, b = g.rsplit('/',1)[1].split('-'); hours += (ts(b)-ts(a))/3600
        for d in rows(g+'/bff.jsonl.gz'):
            n += 1
            if isinstance(d, dict) and d.get('event') in EVS: ev_.append((d.get('ts'), EVS[d['event']], d.get('username')))
        for l in gzip.open(g+'/opa.jsonl.gz', 'rt'):
            net['decisions'] += '"allowed' in l
            if re.search(r'\\?"allowed\\?":\s*false', l): net['denied'] += 1
    out[camp] = dict(hours=round(hours,1), bff_events=n, refusals=dict(collections.Counter(p for _,p,_ in ev_)), opa=dict(net))
print(json.dumps(out, indent=1)); (ev('F0')/'history.json').write_text(json.dumps(out, indent=1))
