"""Records every alert state change (Grafana), evidence record (incident-analyzer) and mail (MailHog) with observation time; polls every 2 s."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
from f0_rules import grafana
import email, email.policy
O = E/'runs-raw'; O.mkdir(exist_ok=True); F = O/'watch.jsonl'; st, mails, evid, boot = {}, set(), set(), True; beat = 0
def get(u): return json.load(urllib.request.urlopen(u, timeout=15))
while True:
    now = time.time()
    try:
        for g in grafana('GET', '/api/prometheus/grafana/api/v1/rules')['data']['groups']:
            for r in g['rules']:
                cur = {json.dumps(a['labels'], sort_keys=True): (a['state'], a.get('activeAt')) for a in r.get('alerts', [])}
                for k in set(cur) | {k for (n, k) in st if n == r['name']}:
                    s = cur.get(k, ('Gone', None))
                    if st.get((r['name'], k)) != s:
                        st[(r['name'], k)] = s; append(F, dict(t=now, kind='rule', boot=boot, rule=r['name'], group=g['name'], labels=json.loads(k), state=s[0], activeAt=s[1], lastEval=r.get('lastEvaluation'), health=r.get('health')))
    except BaseException as e: append(F, dict(t=now, kind='err', src='grafana', e=repr(e)[:200]))
    try:
        for m in get('http://127.0.0.1:8026/api/v2/messages?limit=20')['items']:
            if m['ID'] in mails: continue
            mails.add(m['ID']); h = m['Content']['Headers']; raw = m['Raw']['Data']; msg = email.message_from_string(raw, policy=email.policy.default)
            txt = ' '.join(str(p.get_content()) for p in msg.walk() if p.get_content_maintype() == 'text')
            append(F, dict(t=now, kind='mail', boot=boot, id=m['ID'], created=m['Created'], to=h.get('To'), subject=str(msg['Subject']), names=sorted(set(re.findall(r'victim\d\d|testuser\d\d|merchant01|stepup-demo|spiffe://ztlab\.local/[\w/-]+|crapi-(?:web|community|workshop)-[a-z0-9]{6,10}-[a-z0-9]{5}|PEER_DID_NOT_RETURN_A_CERTIFICATE|CERTIFICATE_VERIFY_FAILED', txt)))[:30]))
    except Exception as e: append(F, dict(t=now, kind='err', src='mail', e=repr(e)[:200]))
    try:
        d = get('http://127.0.0.1:8091/evidence?limit=50'); d = d if isinstance(d, list) else next(v for v in d.values() if isinstance(v, list))
        for x in d:
            i = x.get('evidence_id') or x.get('id')
            if i not in evid: evid.add(i); append(F, dict(t=now, kind='evidence', boot=boot, **{k: v for k, v in x.items() if not isinstance(v, (list, dict))}, extra=[e for v in x.values() if isinstance(v, list) for e in v if isinstance(e, str)][:4]))
    except Exception as e: append(F, dict(t=now, kind='err', src='evidence', e=repr(e)[:200]))
    if now - beat >= 10: append(O/'watch-alive.txt', dict(t=round(now, 1))); beat = now
    boot = False; time.sleep(max(0, 2 - (time.time() - now)))
