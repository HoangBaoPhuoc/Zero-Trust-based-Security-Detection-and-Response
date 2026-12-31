import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1])); from evallib import *
import shlex
SH = lambda c, **k: subprocess.run(['bash','-c',f'. {E}/scripts/nodes.sh; {c}'], capture_output=True, text=True, **k)
NP = 31844; NODE = '10.10.1.10'; GEN = '/home/ubuntu/eval-gen'
USERS = [f'victim{i:02d}' for i in range(1, 16)] + ['testuser01','testuser02']
def nodeport(on):
    if on:
        y = dict(apiVersion='v1', kind='Service', metadata=dict(name='eval-edge', namespace='istio-system', labels=dict(eval='true')), spec=dict(type='NodePort', selector=dict(app='istio-ingressgateway', istio='ingressgateway'), ports=[dict(name='tls', port=8443, targetPort=8443, nodePort=NP)]))
        subprocess.run(['kubectl','--context','ctx-aws','apply','-f','-'], input=json.dumps(y), text=True, check=True, capture_output=True); time.sleep(5)
    else: subprocess.run(['kubectl','--context','ctx-aws','-n','istio-system','delete','svc','eval-edge','--ignore-not-found'], capture_output=True)
def push(n=12):
    """device certificate, sessions and script -> RAM disk of the generator machine (removed by wipe())"""
    s = json.dumps([login(u) for u in USERS[:n]])
    for name, data in (('sess.json', s), ('c.crt', (CA/'issued/test-compliant/device.crt').read_text()), ('c.key', (CA/'issued/test-compliant/device.key').read_text()), ('edge.js', (pathlib.Path(__file__).parent/'edge.js').read_text())):
        r = SH(f'n aws_security "umask 077; cat > {GEN}/{name}"', input=data); assert r.returncode == 0, r.stderr
def wipe(): SH(f'n aws_security "rm -f {GEN}/sess.json {GEN}/c.crt {GEN}/c.key {GEN}/edge.js"')
def k6(rate, paths, warm=30, secs=60):
    t0 = time.time(); r = SH(f'n aws_security "cd {GEN} && ./k6 run --quiet --no-usage-report -e RATE={rate} -e WARM={warm} -e SECS={secs} -e PATHS={paths} -e PORT={NP} -e NODE={NODE} edge.js"', timeout=warm+secs+180)
    l = [x for x in r.stdout.splitlines() if x.startswith('RESULT ')]
    if not l: return dict(rate=rate, start=t0, end=time.time(), error=(r.stderr or r.stdout)[-400:])
    d = json.loads(l[0][7:]); return dict(rate=rate, paths=paths, warm=warm, secs=secs, start=t0, end=time.time(), n=d['reqs'].get('count'), rps=d['reqs'].get('rate'), p50=d['dur'].get('med'), p95=d['dur'].get('p(95)'), p99=d['dur'].get('p(99)'), max=d['dur'].get('max'), failed_rate=d['failed'].get('rate'), dropped=d['dropped'].get('count', 0), status=d['status'], aborted=d['aborted'])
