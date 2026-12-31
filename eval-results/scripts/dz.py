"""Re-measurement of D1-D6 after the infrastructure fix (the PDP decides, one alert per subject).
usage: dz.py d12 | d346 | d5a | d5b | d5c | uid1337 | f2wait      every item: 20 rounds x 10 requests (d5c: 6 rounds)
Two rounds of one subject on one rule: >= 480 s apart AND the subject's alert is back to Normal. Results -> runs.jsonl (item suffix 'z')."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
from f0_rules import grafana
import collections
N, GAP = 10, 480; K = ['kubectl','--context','ctx-aws','-n','crapi']; REGO = 'result.user'
OLD = str(Path.home()/'kltn-rollback-20261129T1434Z/device-test-compliant.bak')
RULE = dict(D1='bị từ chối ở biên', D2='bị từ chối ở biên', D3='Thiết bị không đạt trạng thái an toàn', D4='chưa xác thực tăng cường', D6='BFLA', D5a='Lateral', D5b='Lateral', D5c='Lateral')
_al = threading.Lock()
def firing(rule, subj):
    """state of the alert instance of this subject (any label value containing subj)"""
    with _al: g = grafana('GET', '/api/prometheus/grafana/api/v1/rules')['data']['groups']
    return any(rule.lower() in r['name'].lower() and a['state'].startswith(('Alerting','Pending')) and any(subj in str(v) for v in a['labels'].values()) for x in g if x['name'] != 'eval-refusals' for r in x['rules'] for a in r.get('alerts', []))
def wait_normal(item, subj, last):
    time.sleep(max(0, last + GAP - time.time())); t = time.time()
    while time.time() - t < 1800:
        try:
            if not firing(RULE[item], subj): return round(time.time() - last) if last else None
        except BaseException as e: print('rules API', repr(e)[:80], flush=True)
        time.sleep(10)
    raise RuntimeError(f'{item} {subj}: alert never went back to Normal')
def seen(q, a, out, key='t_loki_visible'):
    while time.time() - a < 90:
        try:
            if loki(q, a-1, time.time()+1, limit=5): out[key] = time.time(); return
        except Exception: pass
        time.sleep(.5)
def dec(q, a, b): return [(n/1e9, json.loads(l)) for n, l, _ in loki(q, a, b)]
hdr = lambda d: d['input']['attributes']['request']['http'].get('headers', {})

# ---- D1, D2: TLS handshake refused at the edge; the subject is the TLS failure reason
def tls(item, cert, needle):
    q = '{namespace="istio-system", app="istio-ingressgateway"} |= "edge_connection" |= "%s"' % needle; last = 0
    for no in range(1, 21):
        gap = wait_normal(item, needle, last); out = {}; t0 = time.time(); th = threading.Thread(target=seen, args=(q, t0, out)); th.start(); rs = []
        for i in range(N): rs.append(call(None, 'GET', f'/health?{item}z', cert=cert)); time.sleep(2)
        t1 = last = time.time(); th.join(); time.sleep(8); L = [json.loads(l) for _, l, _ in loki(q, t0-1, t1+3)]
        http_seen = len(loki('{namespace=~"crapi|istio-system"} |= "/health?%sz"' % item, t0-1, t1+3))
        log_run(item+'z', needle, t0, t1, N, round=no, blocked_caller=sum(r['status'] == 0 for r in rs), logged=len(L), http_lines=http_seen, errors=dict(collections.Counter(r.get('error') for r in rs)), sample=L[:1], t_threshold=rs[5]['start'], since_prev=gap, **out)
        print(item, no, 'caller', sum(r['status'] == 0 for r in rs), 'log', len(L), 'http', http_seen, 'gap', gap, flush=True)

# ---- D3, D4, D6: user requests
SPEC = {'D3': dict(why='device_posture|suspicious_device', cert='test-noncompliant', ok=403, ev='device_trust_denied'), 'D4': dict(why='step_up_required', cert='test-compliant', ok=401, ev='step_up_required'), 'D6': dict(why='insufficient_role', cert='test-compliant', ok=403, ev='rbac_denied')}
ADM = [('DELETE','/identity/api/v2/admin/videos/999999'),('PUT','/workshop/api/management/shop/orders/999999'),('POST','/workshop/api/management/users/all'),('GET','/workshop/api/management/users/all')]
USERS = ['victim13','victim14','victim15','testuser01','testuser02']
def req(i, k):
    if k == 'D3': return 'POST', '/community/api/v2/community/posts', '{"title":"eval D3","content":"x"}'
    if k == 'D4': return 'POST', '/workshop/api/shop/orders', '{"product_id":999999,"quantity":1}'
    m, p = ADM[i % 4]; return m, p, None if m == 'GET' else '{}'
def user_round(k, user, no, gap):
    s = SPEC[k]; ck = login(user, cert=s['cert']); c = Conn(s['cert']); out = {}; rows = []; time.sleep(2)
    q = '{job="opa-decisions", opa_result="false", deny_reason=~"%s"} |= "\\"user\\":\\"%s\\""' % (s['why'], user)
    t0 = time.time(); th = threading.Thread(target=seen, args=(q, t0, out)); th.start()
    for i in range(N):
        m, p, b = req(i, k); r = call(ck, m, p, b, conn=c)
        if r['status'] == 0: c = Conn(s['cert']); r = call(ck, m, p, b, conn=c)
        rows.append(dict(method=m, path=p, start=r['start'], ms=r['ms'], status=r['status'], reason=r['body'][:70].decode(errors='replace'))); time.sleep(3)
    t1 = time.time(); th.join(); time.sleep(15); O = [d for _, d in dec(q, t0-1, t1+5)]
    au = [json.loads(l) for _, l, _ in loki('{job="bff-audit"} |= "%s" |= "%s"' % (s['ev'], user), t0-1, t1+5)]; au = [e for e in au if e.get('event') == s['ev'] and e.get('username') == user]
    log_run(k+'z', user, t0, t1, N, [hdr(d).get('x-request-id') for d in O], round=no, blocked_caller=sum(r['status'] == s['ok'] for r in rows), logged=len({hdr(d).get('x-request-id') for d in O}), reasons=dict(collections.Counter(d['result'].get('deny_reason') for d in O)),
            bff_audit=len(au), decided_by=dict(collections.Counter(e.get('decided_by') for e in au)), rows=rows, t_threshold=rows[5]['start'], since_prev=gap, **out)
    print(k, no, user, 'caller', dict(collections.Counter(r['status'] for r in rows)), 'opa', len(O), 'audit', len(au), dict(collections.Counter(e.get('decided_by') for e in au)), flush=True)
def d346():
    last, busy, lock = {}, set(), threading.Lock(); todo = [(k, n) for n in range(1, 21) for k in SPEC]; tries = collections.Counter()
    def worker():
        while True:
            with lock:
                if not todo: return
                pick = next(((t, u) for t in todo for u in sorted(USERS, key=lambda x: last.get(x, 0)) if u not in busy and time.time() - last.get(u, 0) > GAP), None)
                if pick: todo.remove(pick[0]); busy.add(pick[1])
            if not pick: time.sleep(5); continue
            (k, no), u = pick
            try:
                gap = wait_normal(k, u, last.get(u, 0)); user_round(k, u, no, gap)
            except Exception as e:
                print('FAILED', k, no, u, repr(e)[:200], flush=True)
                with lock:
                    tries[(k, no)] += 1
                    if tries[(k, no)] < 4: todo.append((k, no))
            with lock: busy.discard(u); last[u] = time.time()
    T = [threading.Thread(target=worker) for _ in range(5)]; [t.start() for t in T]; [t.join() for t in T]; print('done, left', todo)

# ---- D5: lateral movement
A = [('crapi-web','crapi-community',8087,'/community/api/v2/community/posts/recent'),('crapi-community','crapi-workshop',8000,'/workshop/api/shop/products'),('crapi-workshop','crapi-community',8087,'/community/api/v2/community/posts/recent')]
B5 = [('crapi-web','crapi-workshop',8000,'/workshop/api/shop/orders/all'),('waf','crapi-community',8087,'/community/api/v2/coupon/validate-coupon'),('waf','crapi-workshop',8000,'/workshop/api/shop/products'),('crapi-workshop','bff',8080,'/workshop/api/shop/products')]
C5 = [('crapi-community','crapi-identity-openstack',30090,'/identity/api/v2/user/dashboard'),('crapi-workshop','crapi-identity-openstack',30090,'/identity/api/v2/user/dashboard')]
def policy(src, dst, port, on):
    n = 'eval-tmp-d5'
    if not on: subprocess.run(K+['delete','networkpolicy',n,'--ignore-not-found'], capture_output=True); return
    y = dict(apiVersion='networking.k8s.io/v1', kind='NetworkPolicy', metadata=dict(name=n, labels=dict(eval='true')), spec=dict(podSelector=dict(matchLabels=dict(app=dst)), policyTypes=['Ingress'], ingress=[{'from': [dict(podSelector=dict(matchLabels=dict(app=src)))], 'ports': [dict(port=port), dict(port=15006)]}]))
    subprocess.run(K+['apply','-f','-'], input=json.dumps(y), text=True, check=True, capture_output=True); time.sleep(8)
def pod_call(src, url, n=10, cont=None, gap=2):
    sh = f'i=0; while [ $i -lt {n} ]; do date +%s; wget -q -O /dev/null -T8 -t1 -S "{url}" 2>&1 | grep -E "HTTP/|timed|refused|reset|unreach" | head -1; i=$((i+1)); sleep {gap}; done'
    if cont == 'istio-proxy': sh = f'i=0; while [ $i -lt {n} ]; do date +%s; curl -s -o /dev/null -m 6 -w "HTTP/1.1 %{{http_code}} exit %{{exitcode}}\\n" "{url}"; i=$((i+1)); sleep {gap}; done'
    t0 = time.time(); o = subprocess.run(K+['exec', f'deploy/{src}', '-c', cont or src, '--', 'sh', '-c', sh], capture_output=True, text=True, timeout=300).stdout
    r = collections.Counter(a or b for a, b in re.findall(r'HTTP/1\.1 (\d+)|(timed|refused|reset|unreach)', o)); f = re.findall(r'^\d{10}$', o, re.M); return t0, time.time(), dict(r), int(f[0]) if f else None, o
def lateral(item, pairs, rounds):
    last = {}; lk = f'/dev/shm/ev-{item}'
    for no in range(1, rounds+1):
        src, dst, port, path = pairs[(no-1) % len(pairs)]; spiffe = f'spiffe://ztlab.local/aws/{src}'; subj = f'{src}-' if item == 'D5a' else spiffe
        gap = wait_normal(item, subj, last.get(src, 0))
        try:
            if item == 'D5b': policy(src, dst, port, True)
            t0, t1, res, first, raw = pod_call(src, f'http://{dst}.crapi.svc.cluster.local:{port}{path}')
        finally:
            if item == 'D5b': policy(0, 0, 0, False)
        last[src] = time.time(); time.sleep(20)
        O = [d for _, d in dec('{job="opa-decisions", opa_result="false", source_principal="%s"}' % spiffe, t0-1, t1+5) if d['input']['attributes']['request']['http']['path'] == path]
        X = [json.loads(l) for _, l, _ in loki('{job="envoy-access", namespace="crapi", pod=~"%s-.*"} |= "%s"' % (src, path), t0-1, t1+5)]; X = [x for x in X if x.get('upstream_cluster', '').startswith('outbound')]
        uf = [x for x in X if 'UF' in str(x.get('response_flags'))]
        log_run(item+'z', src, t0, t1, N, [x.get('trace_id') for x in (uf if item == 'D5a' else X)], round=no, target=dst, path=path, blocked_caller=sum(v for k, v in res.items() if k in ('403','503','refused','timed','reset','unreach')), caller=res, logged=len(uf) if item == 'D5a' else len(O), opa_denied=len(O), uf=len(uf),
                flags=dict(collections.Counter(str(x.get('response_flags')) for x in X)), reasons=dict(collections.Counter(d['result'].get('deny_reason') for d in O)), t_first=first, t_threshold=first, since_prev=gap)
        print(item, no, src, '->', dst, res, 'UF', len(uf), 'opa', len(O), dict(collections.Counter(d['result'].get('deny_reason') for d in O)), 'gap', gap, flush=True)
def uid1337():
    """istio-proxy container runs as uid 1337, whose traffic skips the sidecar: blocked at L4 and, as expected, no trace anywhere"""
    ip = subprocess.run(K+['get','pod','-l','app=crapi-workshop','-o','jsonpath={.items[0].status.podIP}'], capture_output=True, text=True).stdout
    path = '/workshop/api/shop/products?u1337'; t0, t1, res, first, raw = pod_call('crapi-community', f'http://{ip}:8000{path}', cont='istio-proxy'); time.sleep(20)
    n = len(loki('{namespace="crapi"} |= "u1337"', t0-1, t1+15)); (ev('D5')/'uid1337.txt').write_text(raw + f'\nlog lines mentioning the request: {n}\n'); log_run('D5-uid1337', 'crapi-community', t0, t1, N, caller=res, log_lines=n); print('uid1337', res, raw.splitlines()[:4], 'log lines', n)
if __name__ == '__main__':
    m = sys.argv[1]
    if m == 'd12':
        T = [threading.Thread(target=tls, args=a) for a in (('D1', None, 'PEER_DID_NOT_RETURN_A_CERTIFICATE' if len(sys.argv) < 3 else sys.argv[2]), ('D2', OLD, 'CERTIFICATE_VERIFY_FAILED' if len(sys.argv) < 4 else sys.argv[3]))]; [t.start() for t in T]; [t.join() for t in T]; print('d12 done')
    elif m == 'd346': d346()
    elif m == 'd5a': lateral('D5a', A, 20); print('d5a done')
    elif m == 'd5b': lateral('D5b', B5, 20); print('d5b done')
    elif m == 'd5c': lateral('D5c', C5, 6); print('d5c done')
    elif m == 'uid1337': uid1337()
