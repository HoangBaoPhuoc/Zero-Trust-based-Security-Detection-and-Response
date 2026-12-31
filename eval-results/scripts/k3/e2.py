"""E2 (with E3 and K1 sampled at the same time). usage: e2.py load | them | yc9   (them: extra levels between the last good level and the first aborted one)"""
from lib3 import *
import random
O = ev('E2'); PATHS = '/'
def ds(on):
    """detection layer off/on: Promtail on both clusters, alert rules (Grafana) and incident-analyzer. Scoring is a batch job on the admin host, so nothing to stop there."""
    for c in ('ctx-aws','ctx-openstack'):
        p = '[{"op":"remove","path":"/spec/template/spec/nodeSelector/eval-off"}]' if on else '{"spec":{"template":{"spec":{"nodeSelector":{"eval-off":"true"}}}}}'
        subprocess.run(['kubectl','--context',c,'-n','plg-stack','patch','ds','promtail','--type','json' if on else 'strategic','-p',p], check=True, capture_output=True)
    for d in ('grafana','incident-analyzer'): subprocess.run(['kubectl','--context','ctx-aws','-n','plg-stack','scale','deploy',d,'--replicas','1' if on else '0'], check=True, capture_output=True)
    if on:
        for c, r in (('ctx-aws','ds/promtail'),('ctx-openstack','ds/promtail'),('ctx-aws','deploy/grafana'),('ctx-aws','deploy/incident-analyzer')): subprocess.run(['kubectl','--context',c,'-n','plg-stack','rollout','status',r,'--timeout=240s'], check=True, capture_output=True)
    else:
        for _ in range(60):
            n = sum(len([l for l in subprocess.run(['kubectl','--context',c,'-n','plg-stack','get','pod','--no-headers'], capture_output=True, text=True).stdout.splitlines() if l.startswith(('promtail','grafana','incident'))]) for c in ('ctx-aws','ctx-openstack'))
            if not n: break
            time.sleep(3)
def rec(kind, r): append(O/f'{kind}.jsonl', r); log_run('E2' if kind == 'load' else 'K1-YC9', 'aws_security', r['start'], r['end'], r.get('n') or 0, **{k: v for k, v in r.items() if k not in ('start','end','n')}); print(json.dumps(r), flush=True)
nodeport(True)
try:
    push()
    if sys.argv[1] == 'them':
        for rep, order in enumerate(([60, 75, 90], [75, 60, 90], [60, 75, 90]), 1):
            for lv in order: r = k6(lv, PATHS); r.update(rep=rep, them=True); rec('load', r); time.sleep(60)
    elif sys.argv[1] == 'load':
        L = [10, 25, 50, 100, 200, 400]
        for rep in (1, 2, 3):
            stop = None
            for lv in (L if rep != 2 else [25, 10, 100, 50, 200, 400]):          # interleaved; heavy levels stay last so that a stop condition does not spoil the others
                if rep > 1: pass
                r = k6(lv, PATHS); r['rep'] = rep; rec('load', r); time.sleep(45 if lv < 200 else 120)
            push()
    else:
        for pair in (1, 2, 3):
            for on in ((True, False) if pair % 2 else (False, True)):
                if not on: ds(False)
                try: time.sleep(30); r = k6(50, PATHS, 30, 120); r.update(pair=pair, detection='on' if on else 'off'); rec('yc9', r)
                finally:
                    if not on: ds(True)
                time.sleep(30)
finally: wipe(); nodeport(False)
