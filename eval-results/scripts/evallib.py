"""Shared helpers for the evaluation (no secrets are printed or stored in evidence)."""
import http.client, json, os, re, ssl, subprocess, threading, time, urllib.parse, urllib.request, uuid
from pathlib import Path
R = Path(__file__).resolve().parents[2]; E = R/'eval-results'; EV = E/'evidence'; CA = R/'deploy/vendor/device-ca'
HOST, PORT, LOKI = 'crapi.ztlab.local', 18444, 'http://127.0.0.1:13100'
UA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/122.0 Safari/537.36'
_lk = threading.Lock()
PW_TEST = os.environ.get('CRAPI_PILOT_PASSWORD') or next((l.split('=', 1)[1].strip() for l in (open(R/'.env') if (R/'.env').exists() else []) if l.startswith('CRAPI_PILOT_PASSWORD=')), '')

def ev(i): p = EV/i; p.mkdir(parents=True, exist_ok=True); return p
def append(path, row):
    with _lk, open(path, 'a') as f: f.write(json.dumps(row, ensure_ascii=False) + '\n')
def log_run(item, subject, start, end, n, request_ids=(), **kw):
    r = dict(run_id=f'{item}-{uuid.uuid4().hex[:10]}', item=item, subject=subject, start=start, end=end, requests=n, request_ids=list(request_ids), **kw)
    append(E/'runs.jsonl', r); return r

def cp(k, n, a=.05):
    from scipy.stats import beta
    if n == 0: return [None, None]
    return [round(100*float(0 if k == 0 else beta.ppf(a/2, k, n-k+1)), 1), round(100*float(1 if k == n else beta.ppf(1-a/2, k+1, n-k)), 1)]

def ctx(cert='test-compliant'):
    c = ssl.create_default_context(cafile=str(CA/'device-ca.crt'))
    if cert:
        d = Path(cert) if '/' in str(cert) else CA/'issued'/cert
        c.load_cert_chain(d/'device.crt', d/'device.key')
    return c
class Conn(http.client.HTTPSConnection):
    def __init__(s, cert='test-compliant', addr='127.0.0.1', port=PORT, timeout=25, context=None):
        super().__init__(HOST, port, timeout=timeout, context=context or ctx(cert)); s.addr = addr
    def connect(s):
        import socket
        s.sock = s._context.wrap_socket(socket.create_connection((s.addr, s.port), s.timeout), server_hostname=HOST)

def login(user, cert='test-compliant', password=PW_TEST):
    """Real OIDC/PKCE login through the BFF with the repo's own helper; returns the cookie header."""
    env = dict(os.environ, CRAPI_CLIENT_CERT=str(CA/'issued'/cert/'device.crt'), CRAPI_CLIENT_KEY=str(CA/'issued'/cert/'device.key'), PW=password)
    r = subprocess.run(['bash', '-c', f'source {R}/tests/lib/crapi_common.sh; crapi_login "$0" "$PW"', user], env=env, capture_output=True, text=True, timeout=90)
    jar = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ''
    if r.returncode or not jar.startswith('/tmp/'): raise RuntimeError(f'login {user}: {r.stderr.strip()[-200:]}')
    ck = [l.replace('#HttpOnly_', '').rstrip('\n').split('\t') for l in open(jar) if '\t' in l]
    os.unlink(jar)
    return '; '.join(f'{c[5]}={c[6]}' for c in ck if len(c) > 6 and '/kc' not in c[2] and '/realms' not in c[2])

def call(cookie, method, path, body=None, cert='test-compliant', conn=None, headers=None, timeout=25):
    t = time.time(); own = conn is None
    c = conn or Conn(cert, timeout=timeout); h = {'User-Agent': UA, **(headers or {})}
    if cookie: h['Cookie'] = cookie
    if body is not None and 'Content-Type' not in h: h['Content-Type'] = 'application/json'
    try:
        c.request(method, path, body=body, headers=h); r = c.getresponse(); b = r.read()
        return dict(start=t, ms=round(1000*(time.time()-t), 2), status=r.status, rid=r.headers.get('x-request-id'), size=len(b), body=b, headers=dict(r.headers))
    except Exception as e:
        return dict(start=t, ms=round(1000*(time.time()-t), 2), status=0, rid=None, error=f'{type(e).__name__}: {e}', size=0, body=b'', headers={})
    finally:
        if own: c.close()

def loki(q, a, b, limit=5000, direction='forward'):
    """All entries of a LogQL query in [a, b] (paged)."""
    out, s = [], int(a*1e9); e = int(b*1e9)
    while True:
        u = LOKI + '/loki/api/v1/query_range?' + urllib.parse.urlencode(dict(query=q, start=s, end=e, limit=limit, direction=direction))
        d = json.load(urllib.request.urlopen(u, timeout=120))['data']['result']
        rows = sorted((int(v[0]), v[1], x['stream']) for x in d for v in x['values']); out += rows
        if len(rows) < limit: return out
        s = rows[-1][0] + 1
def mask(s):
    s = re.sub(r'(eyJ[\w-]+\.[\w-]+\.)[\w-]+', r'\1****', s)
    return re.sub(r'(?i)((?:x-access-token|authorization|cookie|set-cookie)"?\s*[:=]\s*"?)[^",\n]+', r'\1****', s)
