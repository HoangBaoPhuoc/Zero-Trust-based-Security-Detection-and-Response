"""D1/D2 (20 rounds x 10 handshakes each) then D3, D4, D6 (20 rounds x 10 requests each, one subject per round, threshold 5 in 5 min).
usage: d_users.py d12 | d346 <epoch: do not start a round after this>"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
from concurrent.futures import ThreadPoolExecutor
import collections
N, GAP = 10, 660
OLD = str(Path.home()/'kltn-rollback-20261129T1434Z/device-test-compliant.bak')
SPEC = {'D3': dict(ev='device_trust_denied', cert='test-noncompliant', ok=403), 'D4': dict(ev='step_up_required', cert='test-compliant', ok=401), 'D6': dict(ev='rbac_denied', cert='test-compliant', ok=403)}
ADM = [('DELETE','/identity/api/v2/admin/videos/999999'),('PUT','/workshop/api/management/shop/orders/999999'),('POST','/workshop/api/management/users/all'),('GET','/workshop/api/management/users/all')]
def req(i, k, c, ck):
    if k == 'D3': return 'POST', '/community/api/v2/community/posts', '{"title":"eval D3","content":"x"}'
    if k == 'D4': return 'POST', '/workshop/api/shop/orders', '{"product_id":999999,"quantity":1}'
    m, p = ADM[i % 4]; return m, p, None if m == 'GET' else '{}'
def first_visible(k, user, t0, out):
    q = '{job="bff-audit"} |= "%s" |= "%s"' % (SPEC[k]['ev'], user)
    while time.time() - t0 < 60:
        try:
            if loki(q, t0-1, time.time()+1, limit=5): out['t_loki_visible'] = time.time(); return
        except Exception: pass
        time.sleep(.5)
def round_(k, user, no):
    s = SPEC[k]; ck = login(user, cert=s['cert']); c = Conn(s['cert']); out = {}; rows = []; time.sleep(2)
    t0 = time.time(); th = threading.Thread(target=first_visible, args=(k, user, t0, out)); th.start()
    for i in range(N):
        m, p, b = req(i, k, c, ck); r = call(ck, m, p, b, conn=c)
        if r['status'] == 0: c = Conn(s['cert']); r = call(ck, m, p, b, conn=c)
        rows.append(dict(method=m, path=p, start=r['start'], ms=r['ms'], status=r['status'], reason=r['body'][:70].decode(errors='replace'))); time.sleep(3)
    t1 = time.time(); th.join(); time.sleep(12)
    ev_ = [json.loads(l) for _, l, _ in loki('{job="bff-audit"} |= "%s" |= "%s"' % (s['ev'], user), t0-1, t1+5)]; ev_ = [e for e in ev_ if e.get('event') == s['ev'] and e.get('username') == user]
    log_run(k, user, t0, t1, N, [e.get('request_id') for e in ev_], round=no, blocked_caller=sum(r['status'] == s['ok'] for r in rows), logged=len(ev_), rows=rows, t_threshold=rows[4]['start'], **out)
    print(k, no, user, 'caller', collections.Counter(r['status'] for r in rows), 'log', len(ev_), 'visible', round(out.get('t_loki_visible', 0)-t0, 1), flush=True)
if sys.argv[1] == 'd12':
    for k, cert in (('D1', None), ('D2', OLD)):
        for no in range(1, 21):
            t0 = time.time(); rs = [call(None, 'GET', f'/health?{k}', cert=cert) for _ in range(N)]
            log_run(k, 'admin-host', t0, time.time(), N, round=no, blocked_caller=sum(r['status'] == 0 for r in rs), errors=dict(collections.Counter(r.get('error') for r in rs)))
        t1 = time.time(); print(k, 'done', rs[-1].get('error'), flush=True)
    time.sleep(25); print('gateway/waf/bff access-log lines carrying ?D1/?D2 :', len(loki('{namespace=~"crapi|istio-system"} |~ "/health\\\\?D[12]"', t0-900, time.time())))
else:
    stop = float(sys.argv[2]); users = [f'victim{i:02d}' for i in range(1, 13)]; last, busy, lock = {}, set(), threading.Lock(); todo = [(k, n) for n in range(1, 21) for k in ('D3', 'D4', 'D6')]; done = collections.Counter()
    def worker():
        while time.time() < stop:
            with lock:
                pick = None
                for t in todo:
                    u = [x for x in users if x not in busy and time.time() - last.get((t[0], x), 0) > GAP]
                    if u: pick = (t, min(u, key=lambda x: max(last.get((k, x), 0) for k in SPEC))); break
                if not todo: return
                if pick: todo.remove(pick[0]); busy.add(pick[1])
            if not pick: time.sleep(5); continue
            (k, no), u = pick
            try: round_(k, u, no)
            except Exception as e:
                print('FAILED', k, no, u, repr(e)[:200], flush=True)
                with lock: todo.append((k, no))
            with lock: busy.discard(u); last[(k, u)] = time.time()
    with ThreadPoolExecutor(5) as ex: [ex.submit(worker) for _ in range(5)]
    print('left', todo)
