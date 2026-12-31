"""A5 / kb1-crapi: crAPI workloads on both clusters, and what a user really gets after the Keycloak login behind the mTLS edge.
The deployed BFF has no bridge to the crAPI page's own login state, so the page still shows its own login form although every API call of the session is accepted. Nothing is
stubbed or preset in the browser: the page is shown as it is, and the API answers of the same session are listed. Run outside block 4 with NODE_OPTIONS="--require <dir>/dns-hook.js"."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
from figs import term, scrub; from playwright.sync_api import sync_playwright; from PIL import Image
U = 'https://crapi.ztlab.local:18444'; F = E/'figures'; cd = CA/'issued/test-compliant'; T0 = time.strftime('%F %T', time.gmtime())
APIS = ('/identity/api/v2/user/dashboard', '/identity/api/v2/vehicle/vehicles', '/workshop/api/shop/products', '/community/api/v2/community/posts/recent')
call = "async(ps)=>{const o=[];for(const p of ps){const r=await fetch(p);o.push([r.status,p,(await r.text()).length])}return o}"
with sync_playwright() as p:
    b = p.chromium.launch(args=['--host-resolver-rules=MAP crapi.ztlab.local 127.0.0.1,MAP keycloak.ztlab.local 127.0.0.1'])
    c = b.new_context(viewport=dict(width=1700, height=1000), ignore_https_errors=True, client_certificates=[dict(origin=U, certPath=str(cd/'device.crt'), keyPath=str(cd/'device.key'))]); g = c.new_page()
    g.goto(U+'/', timeout=60000); g.wait_for_timeout(2500); before = g.evaluate(call, list(APIS))
    g.goto(U+'/auth/start', timeout=60000); g.wait_for_timeout(3000); g.fill('#username','testuser01'); g.fill('#password',PW_TEST); g.click('#kc-login'); g.wait_for_timeout(9000)
    after = g.evaluate(call, list(APIS)); url = g.url.split('?')[0]; g.screenshot(path=str(F/'_a5-trang.png')); b.close()
def wl(c):
    r = subprocess.run(['kubectl','--context',c,'-n','crapi','get','deploy,sts','-o','custom-columns=NAME:.metadata.name,KIND:.kind,READY:.status.readyReplicas,WANT:.spec.replicas'], capture_output=True, text=True).stdout
    return f'$ kubectl --context {c} -n crapi get deploy,sts\n' + r
api = '\n'.join(f'{x[0]}  ->  {y[0]}   GET {y[1]}   ({y[2]} byte)' for x, y in zip(before, after))
txt = wl('ctx-openstack') + '\n' + wl('ctx-aws') + '\nMã trả về trước và sau khi đăng nhập Keycloak (cùng trình duyệt, chứng chỉ test-compliant)\n' + api + f'\nTrang sau đăng nhập: {url}'
ev('A5').joinpath('yeu-cau-api.txt').write_text(scrub(f'# {T0} UTC, testuser01\n{txt}\n')); print(txt); term('_a5-term', txt, 110, 30)
a, s = Image.open(F/'_a5-term.png'), Image.open(F/'_a5-trang.png'); s = s.resize((a.width, s.height*a.width//s.width)); im = Image.new('RGB', (a.width, a.height + s.height + 20), 'white'); im.paste(a, (0, 0)); im.paste(s, (0, a.height + 20)); im.save(F/'kb1-crapi.png')
