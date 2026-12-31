"""F2: screenshot each repo alert rule the first time it is seen firing for a D* subject, plus the firing list. usage: shot_alerts.py <hours>"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
from f0_rules import grafana
import base64
from playwright.sync_api import sync_playwright
O = ev('F2'); UID = {r['title']: r['uid'] for r in grafana('GET','/api/v1/provisioning/alert-rules')}; SEC = ('device-rejected-edge','pillar-device-posture','pillar-identity-stepup','bfla-crapi-admin-endpoint','lateral-movement-crapi','access-denied-opa-crapi')
s = {k: base64.b64decode(v).decode() for k, v in json.loads(subprocess.run(['kubectl','--context','ctx-aws','-n','plg-stack','get','secret','grafana-admin-secret','-o','json'], capture_output=True, text=True).stdout)['data'].items()}
u = next((v for k, v in s.items() if 'user' in k.lower()), 'admin'); pw = next(v for k, v in s.items() if 'pass' in k.lower()); done, best, end = {}, 0, time.time() + 3600*float(sys.argv[1])
TITLE = {v: k for k, v in UID.items()}
def table(p):
    """rule list filtered to firing, folder expanded; returns the rule table"""
    p.goto('http://127.0.0.1:3000/alerting/list?search=state:firing&view=list&theme=light', timeout=60000); p.get_by_role('button', name='Expand all').click(timeout=40000)
    p.wait_for_selector('[data-testid="row"], [role="row"]', timeout=40000); p.wait_for_timeout(3000)
def shoot(p, path, uid=None):
    if uid:
        p.locator('[data-testid="row"], [role="row"]').filter(has_text=TITLE[uid][:45]).first.locator('button').first.click(); p.wait_for_timeout(4000)
    p.mouse.move(5, 5); p.wait_for_timeout(600); p.locator('[data-testid="dynamic-table"], table, [role="table"]').first.screenshot(path=str(path))
while time.time() < end and (len(done) < len(SEC) or best < 4):
    try: g = grafana('GET','/api/prometheus/grafana/api/v1/rules')['data']['groups']
    except Exception as e: time.sleep(20); continue
    fire = {UID.get(r['name']): [a for a in r.get('alerts', []) if a['state'].startswith('Alerting')] for x in g for r in x['rules']}; fire = {k: v for k, v in fire.items() if k in SEC and v}
    new = [k for k in fire if k not in done or len(fire[k]) > done[k]]; more = len(fire) > best
    if new or more:
        try:
            with sync_playwright() as p:
                b = p.chromium.launch(); c = b.new_context(viewport=dict(width=1700, height=2100), color_scheme='light'); c.request.post('http://127.0.0.1:3000/login', data=dict(user=u, password=pw)); g_ = c.new_page()
                for k in new:
                    table(g_); shoot(g_, O/f'{k}.png', k); done[k] = len(fire[k])
                    (O/f'{k}.json').write_text(json.dumps(dict(t=time.strftime('%FT%TZ', time.gmtime()), uid=k, alerts=fire[k]), ensure_ascii=False, indent=1)); print(time.strftime('%T'), k, [ {a: b for a, b in x['labels'].items() if a in ('user','pod','source_principal','tls_failure')} for x in fire[k]], flush=True)
                if more: table(g_); shoot(g_, O/'_danh-sach.png'); best = len(fire); print('list', best, flush=True)
                b.close()
        except Exception as e: print('shot', repr(e)[:200], flush=True)
    time.sleep(10)
