"""Offline audit of captured pair-session timing; never emits credentials."""
import hashlib
import json
from collections import Counter
from pathlib import Path

pilot = Path('results/pair-session-pilot-20261116b')
traffic = pilot / 'traffic'
paths = [traffic / name for name in ('plan.json', 'session-events.jsonl', 'requests.jsonl')]
plan = json.loads(paths[0].read_text())
sessions = [json.loads(line) for line in paths[1].read_text().splitlines()]
requests = [json.loads(line) for line in paths[2].read_text().splitlines()]
measurements = [r for r in requests if r['phase'] == 'measurement']
errors = []
expected = {p['pair_id'] for p in plan}
if set(s['pair_id'] for s in sessions) != expected:
    errors.append('Session pair set differs from plan')
if any(n != 1 for n in Counter(s['pair_id'] for s in sessions).values()):
    errors.append('Duplicate session setup for a pair')
pairs = []
for session in sessions:
    pid = session['pair_id']
    rows = [r for r in measurements if r['pair_id'] == pid]
    arms = [p for p in plan if p['pair_id'] == pid]
    if not rows:
        errors.append('Missing measurements: ' + pid)
        continue
    elapsed = max(r['end'] for r in rows) - session['setup_started']
    washout = session['measurement_ready'] - session['setup_started']
    labels = Counter(r['verified_label'] for r in rows)
    checks = dict(actor_matches=all(r['entity'] == session['actor'] for r in rows),
                  after_session_ready=all(r['start'] >= session['measurement_ready'] for r in rows),
                  within_budget=elapsed < session['budget_seconds'],
                  washout_at_least_360s=washout >= 360,
                  requests_match_plan=len(rows) == sum(a['request_count'] for a in arms),
                  both_outcomes=set(labels) == {'benign', 'attack'},
                  no_http_errors=all(r['http_code'] == 200 and r['curl_exit'] == 0 for r in rows))
    if not all(checks.values()):
        errors.append('Failed pair timing/response checks: ' + pid)
    pairs.append(dict(pair_id=pid, elapsed_seconds=elapsed, setup_washout_seconds=washout,
                      remaining_budget_seconds=session['budget_seconds']-elapsed,
                      measured_requests=len(rows), checks=checks))
result = dict(role='offline_session_ledger_audit_not_model_confirmation', passed=not errors,
              errors=errors, sessions=len(sessions), measured_requests=len(measurements), pairs=pairs,
              input_sha256={str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
              limits='Checks captured ledger timing and responses; does not prove server-side session state or replace full trace coverage.')
Path(__file__).with_name('session-audit.json').write_text(json.dumps(result, indent=2))
print(json.dumps(dict(passed=result['passed'], sessions=len(sessions), measured_requests=len(measurements),
                      errors=errors, maximum_pair_elapsed_seconds=max(p['elapsed_seconds'] for p in pairs)), indent=2))
raise SystemExit(bool(errors))
