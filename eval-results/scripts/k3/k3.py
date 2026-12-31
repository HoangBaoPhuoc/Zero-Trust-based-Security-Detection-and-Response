"""K3: 100 alerts at each concurrency 1, 5, 10, 20, 50 to incident-analyzer (webhook format), from the admin host. Mail goes to the in-cluster MailHog only."""
from lib3 import *
from concurrent.futures import ThreadPoolExecutor
O = ev('K3'); H = 'http://127.0.0.1:8091'; mail = lambda: json.load(urllib.request.urlopen('http://127.0.0.1:8026/api/v2/messages?limit=1', timeout=60))['total']
bund = lambda: float(re.search(r'^ztlab_evidence_bundles_total (\S+)', urllib.request.urlopen(H+'/metrics', timeout=60).read().decode(), re.M)[1])
def one(i, lv):
    b = dict(alerts=[dict(status='firing', fingerprint=f'evalk3{lv:02d}{i:03d}', labels=dict(alertname='K3 do tai incident-analyzer', severity='high', category='security', attack_type='access_denied', user=f'k3-{lv}-{i}'), annotations=dict(summary='K3 do tai', description=f'canh bao thu {i} muc dong thoi {lv}'))])
    t = time.time()
    try: r = json.load(urllib.request.urlopen(urllib.request.Request(H+'/grafana-webhook', data=json.dumps(b).encode(), headers={'Content-Type': 'application/json'}), timeout=300)); return time.time()-t, r['processed'], all(e['email_sent'] for e in r['evidence'])
    except Exception as e: return time.time()-t, 0, repr(e)[:80]
for lv in (1, 5, 10, 20, 50):
    m0, b0, t0 = mail(), bund(), time.time()
    with ThreadPoolExecutor(lv) as ex: R = list(ex.map(lambda i: one(i, lv), range(100)))
    t1 = time.time(); time.sleep(10); x = sorted(r[0] for r in R); d = dict(concurrency=lv, sent=100, processed=sum(r[1] for r in R), email_ok=sum(r[2] is True for r in R), errors=[r[2] for r in R if not isinstance(r[2], bool)][:3], bundles=bund()-b0, mails=mail()-m0, lost=100-sum(r[1] for r in R), wall_s=round(t1-t0, 1), p50=round(x[49], 2), p95=round(x[94], 2), max=round(x[-1], 2), start=t0, end=t1)
    append(O/'levels.jsonl', d); log_run('K3', f'conc{lv}', t0, t1, 100, **{k: v for k, v in d.items() if k not in ('start','end')}); print(json.dumps(d), flush=True); time.sleep(30)
