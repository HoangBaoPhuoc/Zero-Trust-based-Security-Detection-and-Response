"""C2: 1 request/s through gateway->waf->bff->community->identity while the certificate of every sidecar is polled every 30 s."""
import sys; sys.path.insert(0, __file__.rsplit('/', 1)[0]); from evallib import *
from concurrent.futures import ThreadPoolExecutor
O = ev('C2'); END = time.time() + float(sys.argv[1])*3600; PATH_ = '/community/api/v2/community/posts/recent?limit=1'
state = dict(cookie=login('testuser01'), t=time.time())
def certs():
    while time.time() < END:
        for c, ns, sel in (('ctx-aws', 'crapi', None), ('ctx-openstack', 'crapi', None), ('ctx-openstack', 'identity', 'app=keycloak'), ('ctx-aws', 'istio-system', 'istio=ingressgateway')):
            try:
                pods = subprocess.run(['kubectl', '--context', c, '-n', ns, 'get', 'pods', '--field-selector=status.phase=Running', '-o', 'name'] + (['-l', sel] if sel else []), capture_output=True, text=True, timeout=30).stdout.split()
                for p in pods:
                    r = subprocess.run(['kubectl', '--context', c, '-n', ns, 'exec', p, '-c', 'istio-proxy', '--', 'curl', '-s', 'localhost:15000/certs'], capture_output=True, text=True, timeout=30).stdout
                    if not r.startswith('{'): continue
                    x = next(cc for z in json.loads(r)['certificates'] for cc in z['cert_chain'] if cc['subject_alt_names'])
                    append(O/'certs.jsonl', dict(t=time.time(), ctx=c, pod=p, spiffe=x['subject_alt_names'][0].get('uri'), serial=x['serial_number'], valid_from=x['valid_from'], expires=x['expiration_time']))
            except Exception as e: append(O/'certs.jsonl', dict(t=time.time(), ctx=c, error=repr(e)[:200]))
        time.sleep(30)
def one(sched):
    r = call(state['cookie'], 'GET', PATH_, timeout=20)
    append(O/'requests.jsonl', dict(sched=sched, t=r['start'], ms=r['ms'], status=r['status'], error=r.get('error')))
    if r['status'] == 401 and time.time() - state['t'] > 60:
        state['t'] = time.time()
        try: state['cookie'] = login('testuser01')
        except Exception as e: append(O/'requests.jsonl', dict(sched=sched, login_error=repr(e)[:200]))
threading.Thread(target=certs, daemon=True).start()
with ThreadPoolExecutor(40) as ex:
    n, t0 = 0, time.time()
    while time.time() < END:
        ex.submit(one, t0 + n); n += 1; time.sleep(max(0, t0 + n - time.time()))
