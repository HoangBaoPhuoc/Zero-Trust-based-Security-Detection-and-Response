"""F0: add the missing per-subject refusal alert rules through the Grafana API (group eval-refusals); prints them and freezes the thresholds."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import base64, hashlib
def grafana(method, path, body=None):
    s = json.loads(subprocess.run('kubectl --context ctx-aws -n plg-stack get secret grafana-admin-secret -o json', shell=True, capture_output=True, text=True).stdout)['data']
    v = {k: base64.b64decode(x).decode() for k, x in s.items()}; u = next((v[k] for k in v if 'user' in k.lower()), 'admin'); p = next(v[k] for k in v if 'pass' in k.lower())
    r = urllib.request.Request('http://127.0.0.1:3000' + path, method=method, data=json.dumps(body).encode() if body is not None else None,
        headers={'Content-Type': 'application/json', 'X-Disable-Provenance': 'true', 'Authorization': 'Basic ' + base64.b64encode(f'{u}:{p}'.encode()).decode()})
    try: d = urllib.request.urlopen(r, timeout=60).read()
    except urllib.error.HTTPError as e: raise SystemExit(f'{method} {path}: {e.code} {e.read()[:500]}')
    return json.loads(d) if d else None
T, W = 5, 300
BFF = 'sum by (username) (count_over_time({job="bff-audit"} | json | event="%s" [5m]))'
RULES = [
 ('eval-device', 'Tru cot Thiet bi - bi tu choi lap lai', BFF % 'device_trust_denied', T, 'access_denied', 'high', 'username'),
 ('eval-identity', 'Tru cot Danh tinh - bi tu choi lap lai', BFF % 'step_up_required', T, 'access_denied', 'high', 'username'),
 ('eval-app', 'Tru cot Ung dung - BFLA lap lai', BFF % 'rbac_denied', T, 'bfla', 'high', 'username'),
 ('eval-network', 'Tru cot Mang - goi ngoai do thi dich vu', 'sum by (source_principal) (count_over_time({job="opa-decisions", opa_result=~".*\\"allowed\\":false.*", source_principal=~".+", source_principal!~".*/aws/bff"} [5m]))', 1, 'lateral_movement', 'critical', 'source_principal')]
if __name__ == '__main__':
    fold = next(f['uid'] for f in grafana('GET', '/api/folders') if f['title'] == 'ZTLab')
    for uid, title, expr, thr, at, sev, subj in RULES:
        grafana('POST', '/api/v1/provisioning/alert-rules', dict(uid=uid, title=title, folderUID=fold, ruleGroup='eval-refusals', orgID=1, condition='C', noDataState='OK', execErrState='OK', **{'for': '0s'},
            data=[dict(refId='A', queryType='instant', relativeTimeRange={'from': W, 'to': 0}, datasourceUid='Loki', model=dict(expr=expr, queryType='instant', instant=True, refId='A')),
                  dict(refId='C', relativeTimeRange={'from': 0, 'to': 0}, datasourceUid='__expr__', model=dict(type='threshold', expression='A', refId='C', conditions=[dict(evaluator=dict(type='gt', params=[thr-1]))]))],
            annotations=dict(summary=f'{title}: {{{{ $labels.{subj} }}}}', description=f'{{{{ $values.A.Value }}}} lan bi tu choi trong 5 phut, nguong {thr}', recommended_response='Nguoi van hanh kiem tra chu the; he thong khong tu thuc thi'),
            labels=dict(category='security', severity=sev, attack_type=at, eval='true')))
    g = grafana('GET', f'/api/v1/provisioning/folder/{fold}/rule-groups/eval-refusals'); print('interval', g['interval'], 'rules', [r['uid'] for r in g['rules']])
    doc = dict(frozen_at=time.strftime('%FT%TZ', time.gmtime()), window_s=W, rules=[dict(uid=u, expr=e, threshold=t, subject=s) for u, _, e, t, _, _, s in RULES], basis='0 refusals of legitimate users in 94.0 h (H6+H7): no data basis; 5 in 5 min is an assumption')
    doc['sha256'] = hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest(); (ev('F0')/'frozen.json').write_text(json.dumps(doc, indent=1)); print(doc['frozen_at'], doc['sha256'])
