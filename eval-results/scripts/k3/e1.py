"""E1: 5 runs per configuration, interleaved order, >= 10,000 measured requests each. usage: e1.py <rate>"""
import sys; sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1])); from evallib import *
import random
rate = int(sys.argv[1]); secs = max(60, -(-10200//rate)); O = ev('E1'); K = ['kubectl','--context','ctx-aws','-n','eval-bench']
CFG = [('0-khong-sidecar','client0','svc0'),('1-mtls','client1','svc1'),('2-mtls-opa','client1','svc2')]; random.seed(20261223); js = (Path(__file__).parent/'bench.js').read_text()
for run in range(1, 6):
    order = CFG[:]; random.shuffle(order)
    for name, cli, svc in order:
        t0 = time.time(); p = subprocess.run(K+['exec','-i',f'deploy/{cli}','-c','k6','--','k6','run','--quiet','--no-usage-report','-e',f'URL=http://{svc}.eval-bench.svc.cluster.local/','-e',f'RATE={rate}','-e',f'SECS={secs}','-'], input=js, capture_output=True, text=True)
        l = [x for x in p.stdout.splitlines() if x.startswith('RESULT ')]
        if not l: print('FAILED', name, run, p.stderr[-300:]); continue
        d = json.loads(l[0][7:]); row = dict(config=name, run=run, rate=rate, secs=secs, start=t0, end=time.time(), n=d['reqs'].get('count'), p50=d['dur'].get('med'), p95=d['dur'].get('p(95)'), p99=d['dur'].get('p(99)'), max=d['dur'].get('max'), dropped=d['dropped'].get('count', 0), failed_rate=d['failed'].get('rate'))
        append(O/'runs.jsonl', row); log_run('E1', name, t0, time.time(), row['n'] or 0, **{k: v for k, v in row.items() if k not in ('start','end','n')}); print(json.dumps(row), flush=True); time.sleep(10)
