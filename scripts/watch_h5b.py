#!/usr/bin/env python3
"""Periodic health check of the H5b run. Read-only: it never restarts or changes anything.
Writes <campaign>/WATCH-STATUS.txt (latest state) and appends only NEW/RESOLVED problems to <campaign>/ALERTS.log.
usage: watch_h5b.py <campaign> [--interval 300]"""
import json, shutil, socket, subprocess, sys, time
from pathlib import Path

o = Path(sys.argv[1]); interval = int(sys.argv[sys.argv.index('--interval') + 1]) if '--interval' in sys.argv else 300
PREFIX = sys.argv[sys.argv.index('--prefix') + 1] if '--prefix' in sys.argv else 'h5b'
EXPORT_START = int(sys.argv[sys.argv.index('--export-start') + 1]) if '--export-start' in sys.argv else 1797150424
CREDIT_MIN = float(sys.argv[sys.argv.index('--credit-min') + 1]) if '--credit-min' in sys.argv else 8
ENV = Path.home() / 'Zero-Trust-based-Security-Detection-and-Response/.env'
SESSIONS = [PREFIX + x for x in ('-bg', '-hb', '-att', '-export', '-finish', '-post')] + ['redeploy']
t_credit, credit = 0, None


def ts(t=None): return time.strftime('%FT%TZ', time.gmtime(t or time.time()))
def jl(p): return [json.loads(l) for l in open(p) if l.strip()]


def checks():
    now, bad = time.time(), []
    plan = json.loads((o / 'attacks-supp/plan.json').read_text())
    for name in ('bg', 'hardbenign'):
        try:
            h = json.loads((o / name / 'heartbeat.json').read_text())
            if (o / 'STOP').exists(): continue
            if now - h['time'] > 600: bad.append(f'{name}: heartbeat stale {int(now - h["time"])}s')
            if h.get('fatal_reason'): bad.append(f'{name}: fatal {h["fatal_reason"]}')
            alive = sum(v == 'running' for v in h['workers'].values())
            if alive < 12: bad.append(f'{name}: only {alive}/12 workers running')
        except Exception as e: bad.append(f'{name}: heartbeat unreadable ({type(e).__name__})')
    try:
        led = jl(o / 'attacks-supp/exec/ledger.jsonl')
        if not any(e.get('event') == 'done' for e in led):
            last = max(e.get('t', 0) for e in led)
            if now - last > plan['step_seconds'] + 2400: bad.append(f'attacks: no ledger event for {int((now - last) / 60)} min')
        for e in led:
            if e.get('event') == 'prepare_failed': bad.append(f'attacks: prepare failed for {e["unit_id"]}: {e.get("reason")}')
            if e.get('event') == 'unit' and (e.get('status') != 'verified' or not e.get('qa_passed')): bad.append(f'attack unit {e["unit_id"]} not verified: {e.get("status")}')
    except Exception as e: bad.append(f'attacks: ledger unreadable ({type(e).__name__})')
    # export: pieces must keep up with closed 30-min windows (+3 min grace)
    done = sorted(p for p in (o / 'gaps').glob('2*') if (p / 'gap.json').exists())
    start_export = EXPORT_START                       # first exported window (campaign launch)
    due = int((now - 180 - start_export) // 1800)
    newest = max((p / 'gap.json' for p in done), key=lambda f: f.stat().st_mtime, default=None)
    age = now - newest.stat().st_mtime if newest else 1e9
    if not (o / 'POST-STATUS.txt').exists() or 'export complete' not in (o / 'POST-STATUS.txt').read_text():
        if due - len(done) >= 2 and age > 1200: bad.append(f'export: {due - len(done)} pieces behind, none finished for {int(age / 60)} min')
        errs = [l for l in (o / 'export.log').read_text().splitlines()[-3:] if ' error ' in l]
        if errs and age > 600: bad.append('export.log error: ' + errs[-1][:120])
    for s in SESSIONS:
        if subprocess.run(['tmux', 'has-session', '-t', '=' + s], capture_output=True).returncode and not (s == PREFIX + '-post' and 'SCORED' in (o / 'POST-STATUS.txt').read_text() if (o / 'POST-STATUS.txt').exists() else False):
            if s in (PREFIX + '-finish', PREFIX + '-post') and (o / 'STOP').exists(): continue
            if s == PREFIX + '-att' and any('"done"' in l for l in open(o / 'attacks-supp/exec/ledger.jsonl')): continue
            if s in (PREFIX + '-bg', PREFIX + '-hb') and (o / 'STOP').exists(): continue
            bad.append(f'tmux {s} missing')
    for port, what in ((13100, 'Loki'), (18444, 'ingress')):
        try: socket.create_connection(('127.0.0.1', port), 3).close()
        except OSError: bad.append(f'port-forward {what} :{port} down')
    free = shutil.disk_usage(o).free / 2**30
    if free < 5: bad.append(f'disk free {free:.1f} GB')
    global t_credit, credit
    if now - t_credit > 1800:
        t_credit = now
        try:
            env = dict(l.strip().replace('export ', '', 1).split('=', 1) for l in ENV.read_text().splitlines() if '=' in l and not l.lstrip().startswith('#'))
            env = {k: v.strip('"\'') for k, v in env.items() if k.startswith('AWS_')}
            r = subprocess.run(['aws', 'freetier', 'get-account-plan-state', '--region', 'us-east-1', '--query', 'accountPlanRemainingCredits.amount', '--output', 'text'],
                               capture_output=True, text=True, timeout=60, env={**__import__('os').environ, **env})
            credit = float(r.stdout)
        except Exception: credit = None
    if credit is not None and credit < CREDIT_MIN: bad.append(f'AWS credit low: {credit:.2f} USD (< {CREDIT_MIN})')
    return bad, dict(pieces=len(done), due=due, credit=credit, free_gb=round(free, 1))


prev = set()
while True:
    try: bad, info = checks()
    except Exception as e: bad, info = [f'watcher error {type(e).__name__}: {e}'], {}
    cur = set(bad)
    with open(o / 'ALERTS.log', 'a') as f:
        for b in sorted(cur - prev): f.write(f'{ts()} PROBLEM {b}\n')
        for b in sorted(prev - cur): f.write(f'{ts()} RESOLVED {b}\n')
    (o / 'WATCH-STATUS.txt').write_text(f'{ts()} {"OK" if not bad else "PROBLEMS"} {info}\n' + ''.join(f'  - {b}\n' for b in bad))
    prev = cur
    if (o / 'POST-STATUS.txt').exists() and ('SCORED' in (o / 'POST-STATUS.txt').read_text() or 'NOT run' in (o / 'POST-STATUS.txt').read_text()): break
    time.sleep(interval)
