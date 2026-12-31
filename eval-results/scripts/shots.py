"""UI screenshots: Grafana (A6), Keycloak (A7), crAPI behind the mTLS edge (A5). Credentials come from cluster Secrets, never printed."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import base64
from playwright.sync_api import sync_playwright
def sec(ctx_, ns, name): return {k: base64.b64decode(v).decode() for k, v in json.loads(subprocess.run(['kubectl','--context',ctx_,'-n',ns,'get','secret',name,'-o','json'], capture_output=True, text=True).stdout)['data'].items()}
F = E/'figures'; F.mkdir(exist_ok=True); want = sys.argv[1:] or ['graf','kc','crapi']
with sync_playwright() as p:
    b = p.chromium.launch(args=['--host-resolver-rules=MAP crapi.ztlab.local 127.0.0.1,MAP keycloak.ztlab.local 127.0.0.1'])
    if 'graf' in want:
        s = sec('ctx-aws','plg-stack','grafana-admin-secret'); u = next((v for k, v in s.items() if 'user' in k.lower()), 'admin'); pw = next(v for k, v in s.items() if 'pass' in k.lower())
        c = b.new_context(viewport=dict(width=1700, height=1000), http_credentials=dict(username=u, password=pw, send='always'), color_scheme='light', extra_http_headers={}); g = c.new_page()
        d = c.request.get('http://127.0.0.1:3000/api/search?type=dash-db', headers={'Authorization': 'Basic ' + base64.b64encode(f'{u}:{pw}'.encode()).decode()}).json(); print([(x['uid'], x['title']) for x in d])
        c.request.post('http://127.0.0.1:3000/login', data=dict(user=u, password=pw))
        for x in d: 
            if x['uid'] in ('ztlab-security-overview','crapi-attack-surface','zta-security-overview'):
                g.goto(f"http://127.0.0.1:3000/d/{x['uid']}?from=now-3h&to=now&theme=light&kiosk", timeout=60000); g.wait_for_timeout(12000); g.screenshot(path=str(F/f"_graf-{x['uid']}.png"))
    if 'kc' in want:
        s = sec('ctx-openstack','identity','keycloak-secret'); print(sorted(s)); u = next((v for k, v in s.items() if 'user' in k.lower() and 'db' not in k.lower()), 'admin'); pw = next(v for k, v in s.items() if 'admin' in k.lower() and 'pass' in k.lower())
        c = b.new_context(viewport=dict(width=1700, height=1000)); g = c.new_page(); g.goto('http://localhost:8180/admin/master/console/#/ztlab/clients', timeout=60000); g.wait_for_timeout(4000); print(g.url[:80])
        if g.locator('#username').count(): g.fill('#username', u); g.fill('#password', pw); g.click('#kc-login'); g.wait_for_timeout(6000)
        for n in ('clients','authentication'):
            g.goto(f'http://localhost:8180/admin/master/console/#/ztlab/{n}'); g.wait_for_timeout(6000); g.screenshot(path=str(F/f'_kc-{n}.png'))
    if 'crapi' in want:
        cd = CA/'issued/test-compliant'; c = b.new_context(viewport=dict(width=1700, height=1000), ignore_https_errors=True, client_certificates=[dict(origin='https://crapi.ztlab.local:18444', certPath=str(cd/'device.crt'), keyPath=str(cd/'device.key'))]); g = c.new_page()
        g.goto('https://crapi.ztlab.local:18444/auth/start', timeout=60000); g.wait_for_timeout(3000); print(g.url[:70]); g.fill('#username','testuser01'); g.fill('#password',PW_TEST); g.click('#kc-login'); g.wait_for_timeout(9000)
        g.goto('https://crapi.ztlab.local:18444/login'); g.wait_for_timeout(8000); g.on('response', lambda r: print(r.status, r.url[:90]) if 'auth/login' in r.url else None); g.fill('#basic_email','testuser01@ztlab.local') if g.locator('#basic_email').count() else None; g.fill('#basic_password',PW_TEST) if g.locator('#basic_password').count() else None; g.keyboard.press('Enter'); g.wait_for_timeout(15000); print(g.url); g.screenshot(path=str(F/'_crapi.png'))
    b.close()
