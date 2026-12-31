"""D5: lateral movement. a = system untouched; b = one temporary NetworkPolicy eval-tmp-d5 per pair (opens exactly that pair), removed right after.
20 rounds x 10 requests each part, callers rotate (community, workshop, web, waf), >= 11 min between rounds of one caller."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections
K = ['kubectl','--context','ctx-aws','-n','crapi']; part = sys.argv[1]
PAIRS = [('crapi-community','crapi-workshop',8000,'/workshop/api/shop/products'),('crapi-workshop','crapi-community',8087,'/community/api/v2/community/posts/recent'),
         ('crapi-web','crapi-workshop',8000,'/workshop/api/shop/orders/all'),('waf','crapi-community',8087,'/community/api/v2/coupon/validate-coupon')]
def policy(src, dst, port, on):
    if not on: subprocess.run(K+['delete','networkpolicy','eval-tmp-d5','--ignore-not-found'], capture_output=True); return
    y = dict(apiVersion='networking.k8s.io/v1', kind='NetworkPolicy', metadata=dict(name='eval-tmp-d5', labels=dict(eval='true')), spec=dict(podSelector=dict(matchLabels=dict(app=dst)), policyTypes=['Ingress'], ingress=[{'from': [dict(podSelector=dict(matchLabels=dict(app=src)))], 'ports': [dict(port=port)]}]))
    subprocess.run(K+['apply','-f','-'], input=json.dumps(y), text=True, check=True, capture_output=True); time.sleep(8)
last = {}
try:
    for no in range(1, 21):
        src, dst, port, path = PAIRS[(no-1) % 4]; time.sleep(max(0, last.get(src, 0) + 660 - time.time()))
        if part == 'b': policy(src, dst, port, True)
        url = f'http://{dst}.crapi.svc.cluster.local:{port}{path}'
        sh = f'i=0; while [ $i -lt 10 ]; do date +%s; wget -q -O /dev/null -T5 -t1 -S "{url}" 2>&1 | grep -E "HTTP/|timed|refused|reset|unreach" | head -1; i=$((i+1)); sleep 2; done'
        t0 = time.time(); out = subprocess.run(K+['exec',f'deploy/{src}','-c',src,'--','sh','-c',sh], capture_output=True, text=True, timeout=200).stdout; t1 = time.time()
        if part == 'b': policy(src, dst, port, False)
        last[src] = time.time(); time.sleep(45)
        q = f'{{job="opa-decisions", opa_result=~".*\\"allowed\\":false.*", source_principal="spiffe://ztlab.local/aws/{src}"}}'
        den = [(n/1e9, json.loads(l)) for n, l, _ in loki(q, t0-1, t1+5)]; den = [(n, d) for n, d in den if d['input']['attributes']['request']['http']['path'] == path]
        first = [int(x) for x in re.findall(r'^\d{10}$', out, re.M)]
        res = collections.Counter(re.findall(r'HTTP/1\.1 (\d+)|(timed|refused|reset|unreach)', out)); res = {a or b: v for (a, b), v in res.items()}
        log_run('D5'+part, src, t0, t1, 10, [d['input']['attributes']['request']['http']['headers'].get('x-request-id') for _, d in den], round=no, target=dst, path=path, blocked_caller=res.get('403', 0)+sum(v for k, v in res.items() if not k.isdigit()), caller=res, opa_denied=len(den), t_first=first[0] if first else None, opa_first=den[0][0] if den else None)
        print(part, no, src, '->', dst, res, 'opa', len(den), flush=True)
finally:
    policy(0, 0, 0, False)
