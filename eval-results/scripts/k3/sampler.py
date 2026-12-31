"""every 10 s until killed: container CPU/memory (metrics-server), Loki/Promtail counters, newest-line lag. usage: sampler.py <out.jsonl>"""
from lib3 import *
out = sys.argv[1]; C = {'ctx-aws': ['crapi','plg-stack','istio-system','eval-bench'], 'ctx-openstack': ['crapi','plg-stack','identity']}
raw = lambda c, u: subprocess.run(['kubectl','--context',c,'get','--raw',u], capture_output=True, text=True, timeout=20).stdout
KEEP = re.compile(r'^(loki_distributor_(?:lines|bytes)_received_total|loki_discarded_(?:samples|bytes)_total|loki_ingester_memory_streams|promtail_(?:read_lines|sent_entries|dropped_entries|sent_bytes|dropped_bytes)_total|promtail_file_bytes_total|promtail_read_bytes_total|process_cpu_seconds_total|process_resident_memory_bytes)(\{[^}]*\})? (\S+)', re.M)
def metrics(c, pod, port):
    d = {}
    for n, l, v in KEEP.findall(raw(c, f'/api/v1/namespaces/plg-stack/pods/{pod}:{port}/proxy/metrics')):
        k = n + ('|' + re.search(r'reason="([^"]+)"', l)[1] if 'reason="' in l else ''); d[k] = d.get(k, 0) + float(v)
    return d
while True:
    t = time.time()
    try:
        for c, ns in C.items():
            for x in ns:
                try: it = json.loads(raw(c, f'/apis/metrics.k8s.io/v1beta1/namespaces/{x}/pods') or '{}').get('items', [])
                except ValueError: it = []
                for p in it:
                    for k in p['containers']: append(out, dict(t=t, kind='top', c=c, ns=x, pod=p['metadata']['name'], cont=k['name'], cpu=k['usage']['cpu'], mem=k['usage']['memory'], at=p['timestamp']))
            for p in subprocess.run(['kubectl','--context',c,'-n','plg-stack','get','pod','-o','name'], capture_output=True, text=True, timeout=20).stdout.split():
                p = p[4:]
                if p.startswith(('loki-','promtail-')): append(out, dict(t=t, kind='log', c=c, pod=p, **metrics(c, p, 3100 if p.startswith('loki') else 9080)))
        a = time.time()
        for cl in ('aws','openstack'):
            try: L = loki('{job="envoy-access", cloud="%s"}' % cl, a-300, a+1, limit=1, direction='backward') if False else json.load(urllib.request.urlopen(LOKI+'/loki/api/v1/query_range?'+urllib.parse.urlencode(dict(query='{job="envoy-access", cloud="%s"}' % cl, start=int((a-300)*1e9), end=int((a+1)*1e9), limit=1, direction='backward')), timeout=15))['data']['result']; ts = max(int(v[0]) for s in L for v in s['values'])/1e9; append(out, dict(t=a, kind='lag', cloud=cl, newest_age=round(time.time()-ts, 2)))
            except Exception as e: append(out, dict(t=a, kind='lag', cloud=cl, err=repr(e)[:80]))
    except Exception as e: append(out, dict(t=t, kind='err', e=repr(e)[:200]))
    time.sleep(max(0, 10 - (time.time() - t)))
