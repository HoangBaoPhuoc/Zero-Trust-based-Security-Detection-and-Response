"""M1: 50 requests to paths/methods that the service graph does not declare, from one valid session. Caller status + BFF/OPA logs."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
ck = login('testuser01'); t0 = time.time(); rows = []
P_ = [('PATCH','/community/api/v2/community/posts/x'),('DELETE','/community/api/v2/community/posts/x'),('PUT','/community/api/v2/coupon/x'),('DELETE','/workshop/api/shop/orders/999999'),('PATCH','/workshop/api/shop/orders/999999'),
      ('GET','/community/internal/debug'),('GET','/workshop/admin/'),('GET','/workshop/internal/config'),('GET','/identity/actuator/env'),('PATCH','/identity/api/v2/user/none')]
for i in range(50):
    m, p = P_[i % 10]; p = f'{p}?n={i//10}' if m == 'GET' else p
    r = call(ck, m, p, body='{}' if m != 'GET' else None); rows.append(dict(i=i, method=m, path=p, status=r['status'], start=r['start'], ms=r['ms'], body=r['body'][:80].decode(errors='replace')))
t1 = time.time(); time.sleep(20)
bff = [json.loads(l) for _, l, _ in loki('{job="bff-audit"} |= "testuser01"', t0-1, t1+2)]
opa = [json.loads(l) for _, l, s in loki('{job="opa-decisions", opa_result=~".*\\"allowed\\":false.*"}', t0-1, t1+2)]
den = [(d['input']['attributes']['request']['http']['method'], d['input']['attributes']['request']['http']['path'], d['input']['attributes']['source'].get('principal')) for d in opa]
for r in rows:
    r['opa_denied'] = any(m == r['method'] and q == r['path'] for m, q, _ in den); r['bff_denied'] = any(b.get('path') == r['path'].split('?')[0] and b.get('event','').endswith(('denied','required')) and abs(b['ts']-r['start']) < 5 for b in bff)
    r['both'] = r['status'] in (401, 403) and (r['opa_denied'] or r['bff_denied'])
O = ev('M1'); (O/'requests.json').write_text(json.dumps(rows, indent=1)); k = sum(r['both'] for r in rows)
import collections
print('denied by caller+log', k, '/50', cp(k, 50)); print(collections.Counter((r['method'], r['path'].split('?')[0], r['status'], r['bff_denied'], r['opa_denied']) for r in rows))
log_run('M1', 'testuser01', t0, t1, 50, denied=k)
