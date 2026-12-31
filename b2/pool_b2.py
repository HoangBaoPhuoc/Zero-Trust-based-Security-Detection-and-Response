"""Which existing reports has nobody opened? usage: pool_b2.py <reports.csv: id,created epoch,owner email,role> <candidate ids json> <out json>
Asks Loki for every OPA decision on each candidate from its creation until now. Read-only."""
import collections, csv, json, re, sys, time, urllib.parse, urllib.request
R = {int(a): (float(b), c.split('@')[0]) for a, b, c, d in csv.reader(open(sys.argv[1]))}; C = sorted(int(k) for k in json.load(open(sys.argv[2])) if R[int(k)][0] > 1797900000)
rx, t, seen, now = '(' + '|'.join(map(str, C)) + ')', min(R[k][0] for k in C) - 60, collections.Counter(), time.time(); n = 0
while t < now:
    e = min(t + 1800, now); q = urllib.parse.urlencode(dict(query='{app="opa"} |~ "report_id=%s[^0-9]"' % rx, start=int(t*1e9), end=int(e*1e9), limit=1000)); n += 1
    for s in json.load(urllib.request.urlopen('http://localhost:13100/loki/api/v1/query_range?' + q, timeout=120))['data']['result']:
        for _, l in s['values']:
            for m in re.findall(r'report_id=(\d+)', l): seen[int(m)] += 1
    t = e
P = {k: dict(owner=R[k][1], created=R[k][0]) for k in C if not seen[k]}
json.dump(P, open(sys.argv[3], 'w'), indent=1); print(n, 'queries;', len(C), 'candidates;', len(P), 'never opened; opened after all:', {k: v for k, v in seen.items() if k in C})
