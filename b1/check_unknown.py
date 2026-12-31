"""How OPA logged every read of the frozen targets (B1 precondition 3). usage: check_unknown.py <plan dir>.  Prints object_verdict per target, seen at the service that owns the report."""
import collections, json, sys, time, urllib.parse, urllib.request
from pathlib import Path
d = Path(sys.argv[1]); P = json.loads((d/'plan.json').read_text())['units']; T = json.loads((d/'plan.targets.json').read_text()); bad = 0
for u in P:
    for v, k in T[u['unit_id']].items():
        q = urllib.parse.urlencode(dict(query=f'{{app="opa"}} |= "report_id={k}"', start=int(u['start']*1e9), end=int(min(u['end'], time.time())*1e9), limit=1000))
        r = json.load(urllib.request.urlopen('http://localhost:13100/loki/api/v1/query_range?' + q, timeout=60))['data']['result']; c = collections.Counter()
        for s in r:
            for _, l in s['values']:
                x = json.loads(l); a = x['input']['attributes']
                if a['request']['http']['path'].endswith(f'report_id={k}') and 'crapi-workshop' in a['destination'].get('principal', ''): c[x['result'].get('object_verdict')] += 1
        ok = bool(c) and set(c) == {'unknown'}; bad += not ok; print(u['unit_id'], u['actor'], '->', v, 'report', k, dict(c), 'OK' if ok else 'KHONG DAT')
print('DAT' if not bad else f'{bad} muc tieu khong dat'); sys.exit(bool(bad))
