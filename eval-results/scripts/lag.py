import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
# lag per promtail: newest line of the OPA health probes and proxy lines on each AWS node (always-on traffic)
now = time.time(); m = []
for p in subprocess.run(['kubectl','--context','ctx-aws','-n','crapi','get','pod','-l','app=opa','-o','jsonpath={.items[*].metadata.name}'], capture_output=True, text=True).stdout.split():
    for j in ('opa-decisions','envoy-access'):
        u = LOKI+'/loki/api/v1/query_range?'+urllib.parse.urlencode(dict(query=f'{{job="{j}", pod="{p}"}}', start=int((now-3000)*1e9), end=int(now*1e9), limit=1, direction='backward')); d = json.load(urllib.request.urlopen(u, timeout=60))['data']['result']
        x = now - max([int(v[0]) for s in d for v in s['values']] or [0])/1e9; m.append(x); print(p[-5:], j, round(x, 1))
print(round(max(m), 1))
