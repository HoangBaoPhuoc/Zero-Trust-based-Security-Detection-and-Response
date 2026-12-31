"""B3, B4, C1, C3: one request traced on every hop, token claims, valid device read + write."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import base64, collections
ck = login('testuser01'); c = Conn(); T = {}
def one(m, p, b=None): r = call(ck, m, p, body=b, conn=c); r.pop('headers'); r['body'] = r['body'][:120].decode(errors='replace'); return dict(method=m, path=p, **r)
t0 = time.time(); tag = str(int(t0))
T['B4'] = one('GET', f'/workshop/api/shop/products?ev={tag}'); T['B3'] = one('GET', f'/identity/api/v2/user/dashboard?ev={tag}')
T['C3_read'] = one('GET', '/community/api/v2/community/posts/recent?limit=1'); T['C3_write'] = one('POST', '/community/api/v2/community/posts', json.dumps(dict(title='eval C3', content='ghi tu thiet bi hop le')))
time.sleep(25); t1 = time.time()
gw = [l for _, l, _ in loki('{namespace="istio-system"} |= "ev=%s"' % tag, t0-2, t1)]
env = [(l, s) for _, l, s in loki('{job="envoy-access"} |= "ev=%s"' % tag, t0-2, t1)]
opa = [json.loads(l) for _, l, _ in loki('{job="opa-decisions"} |= "ev=%s"' % tag, t0-2, t1)]
bff = [l for _, l, _ in loki('{job="bff-audit"} |= "testuser01"', t0-120, t1)]
J = lambda l: json.loads(l)
for k in ('B4', 'B3'):
    p = T[k]['path']; print('==', k, T[k]['status'], T[k]['ms'], 'ms'); hops = []
    for l in gw: hops.append(('gateway', J(l)))
    for l, s in env: hops.append((f"{s['cloud']}/{s.get('service_name')}", J(l)))
    hops = sorted([(n, d) for n, d in hops if d.get('path') == p], key=lambda x: x[1]['timestamp'])
    for n, d in hops: print(f"{d['timestamp']} {n:26} {d['upstream_cluster'][:58]:58} {d['response_code']} {d['response_time']}ms peer={d['svid']} id={str(d['trace_id'])[:8]} src={d['source_ip']}")
    od = [d for d in opa if d['input']['attributes']['request']['http']['path'] == p]
    for d in od: a = d['input']['attributes']; print('  OPA', a['source'].get('principal'), '->', a['destination'].get('principal'), d['result'], 'id', a['request']['http'].get('headers', {}).get('x-request-id', '')[:8])
    T[k+'_hops'] = [dict(hop=n, **d) for n, d in hops]; T[k+'_opa'] = [dict(src=d['input']['attributes']['source'].get('principal'), dst=d['input']['attributes']['destination'].get('principal'), result=d['result'], rid=d['input']['attributes']['request']['http'].get('headers',{}).get('x-request-id')) for d in od]
tok = next((d['input']['attributes']['request']['http']['headers'].get('x-access-token') for d in opa if d['input']['attributes']['request']['http'].get('headers', {}).get('x-access-token')), None)
print('token in decision log (unmasked in Loki):', bool(tok))
if tok:
    h, p = [json.loads(base64.urlsafe_b64decode(x + '=='*1)) for x in tok.split('.')[:2]]
    cl = {k: p.get(k) for k in ('iss','aud','azp','typ','acr','preferred_username','iat','exp')}; cl['roles'] = p['realm_access']['roles']; cl['lifetime_s'] = p['exp']-p['iat']; cl['alg'] = h['alg']; T['C1'] = cl; print('C1', json.dumps(cl))
print('C3', T['C3_read']['status'], T['C3_write']['status'], T['C3_write']['body'])
login_ev = [J(l) for l in bff if '"user_login"' in l][-1]; print('login', {k: login_ev.get(k) for k in ('username','acr','device_id','device_posture','device_trust','stepup')})
T['login'] = {k: v for k, v in login_ev.items() if k not in ('sid','email')}
ev('B3'); ev('B4'); (ev('C1')/'claims.json').write_text(json.dumps(T.get('C1'), indent=1)); (ev('B4')/'trace.json').write_text(mask(json.dumps(T, indent=1)))
