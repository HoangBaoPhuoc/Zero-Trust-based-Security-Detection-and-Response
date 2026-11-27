#!/usr/bin/env python3
"""Policy-plane probes for campaign v8: BFLA, lateral movement, SQLi-through-WAF and step-up, on a fixed pre-computed schedule, with their own ledger.

Why: the dataset must also contain the attack classes the static PDP is supposed to block (proposal Muc 2/5/7), so that the
"which control stops which attack" matrix is measured on the SAME collection as the BOLA units and the benign background.
These are not ML targets. Each probe re-uses an existing, already-reviewed scenario script and records what it observed.

  python3 tests/campaign_probes_v8.py plan --start <epoch> --hours 168 --out probes-plan.json [--windows plan.windows.json]
  python3 tests/campaign_probes_v8.py run  --plan probes-plan.json --out <new dir>

Safety properties (tested): deterministic schedule; no two probes closer than MIN_GAP; no probe inside a BOLA attack-unit slot;
a probe that is late by more than LATE_LIMIT is skipped and recorded, never run out of schedule; the ledger is append-only;
script output is stored only as status codes, a hash and a redacted 3-line tail; SIGTERM/SIGINT stop cleanly.
No cluster mutation happens here beyond what the reused scripts do (an HTTP denial attempt; lateral = a `wget` exec inside an existing pod).
"""
import argparse
import hashlib
import json
import os
import random
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))

FAMILIES = {                                  # family -> (script, variants as env overrides; the 2nd variant is the holdout)
    'bfla': ('crapi_bfla.sh', [dict(PACE='burst'), dict(PACE='slow')]),
    'lateral_movement': ('crapi_lateral_movement.sh', [dict(VP_SOURCE_PRINCIPAL='crapi-community', PACE='burst'),
                                                       dict(VP_SOURCE_PRINCIPAL='crapi-web', PACE='burst')]),
    # WAF (ModSecurity CRS, DetectionOnly) signature baseline: same valid user as BOLA, injection payloads. Requests still pass through.
    'sqli_waf': ('crapi_sqli_waf.sh', [dict()]),
    # Dynamic policy: a sensitive action with an acr=1 session must be refused (step_up_required). If that control ever failed, the script's
    # reset-password call could change the lab account testuser01's password.
    'step_up': ('crapi_step_up.sh', [dict()]),
}
# GUARD: probes use other identities than the BOLA actors (testuser01, kubectl exec), so a 5 minute margin around each BOLA window is enough;
# 30 minutes made the busy windows of 132 units cover the whole week and no probe could be placed.
MIN_GAP, LATE_LIMIT, GUARD, SEED, TIMEOUT = 1200, 900, 300, 23520414, 900
CODE = re.compile(r'HTTP[ =:]*([0-9]{3})')


def schedule(start, hours, per_family_per_day=4, windows=(), seed=SEED, families=FAMILIES):
    """Deterministic probe times. `windows` = [{'start','end'}] busy intervals (BOLA unit slots) that probes must stay out of,
    with GUARD seconds of margin on both sides."""
    rng = random.Random(seed)
    end = start + hours * 3600
    busy = [(w['start'] - GUARD, w['end'] + GUARD) for w in windows]
    taken, out = [], []
    days = max(1, int(hours // 24))
    for family in sorted(families):
        count = per_family_per_day * days
        placed = 0
        for _ in range(count * 400):
            if placed == count:
                break
            t = start + 1800 + rng.random() * (end - start - 3600)
            if any(a <= t < b for a, b in busy) or any(abs(t - u) < MIN_GAP for u in taken):
                continue
            taken.append(t)
            out.append(dict(family=family, t=round(t, 1), variant=placed % len(families[family][1])))
            placed += 1
        if placed < count:
            raise ValueError(f'Could not place {count} {family} probes outside busy windows')
    out.sort(key=lambda p: p['t'])
    for i, probe in enumerate(out, 1):
        probe['probe_id'] = 'P%03d' % i
    return dict(version=1, start=start, end=end, seed=seed, min_gap=MIN_GAP, guard=GUARD, probes=out)


def redact(text):
    from campaign_chunks_v8 import redact_text
    return redact_text(text)


def run_one(probe, script_dir=HERE, families=FAMILIES, runner=subprocess.run):
    script, variants = families[probe['family']]
    env = dict(os.environ, **variants[probe['variant']])
    started = time.time()
    try:
        result = runner(['bash', str(Path(script_dir) / script)], capture_output=True, text=True, timeout=TIMEOUT, env=env, cwd=str(ROOT))
        rc, text = result.returncode, (result.stdout or '') + (result.stderr or '')
    except subprocess.TimeoutExpired:
        rc, text = 124, 'timeout'
    lines = [l for l in text.splitlines() if l.strip()]
    return dict(probe_id=probe['probe_id'], family=probe['family'], variant=probe['variant'],
                variant_env=variants[probe['variant']], scheduled=probe['t'], started=started, ended=time.time(), rc=rc,
                http_codes=CODE.findall(text), output_sha256=hashlib.sha256(text.encode()).hexdigest(),
                tail=[redact(l)[:300] for l in lines[-3:]], status='ran')


def run(plan, out, runner=subprocess.run, clock=time, stop=None, families=FAMILIES, script_dir=HERE):
    out, stop = Path(out), stop or threading.Event()
    out.mkdir(parents=True, mode=0o700)
    (out / 'plan.json').write_text(json.dumps(plan, indent=2))
    ledger = out / 'probes.jsonl'

    def append(row):
        with ledger.open('a') as file:
            file.write(json.dumps(row) + '\n')
            file.flush()
            os.fsync(file.fileno())
    for probe in plan['probes']:
        while not stop.is_set() and clock.time() < probe['t']:
            stop.wait(min(30, max(0.0, probe['t'] - clock.time())))
        if stop.is_set():
            append(dict(probe_id=probe['probe_id'], family=probe['family'], status='stopped'))
            break
        if clock.time() - probe['t'] > LATE_LIMIT:
            append(dict(probe_id=probe['probe_id'], family=probe['family'], status='skipped_late', scheduled=probe['t'], now=clock.time()))
            continue
        append(run_one(probe, script_dir, families, runner))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    a = sub.add_parser('plan')
    a.add_argument('--start', type=int, required=True)
    a.add_argument('--hours', type=float, default=168)
    a.add_argument('--per-family-per-day', type=int, default=4)
    a.add_argument('--windows', type=Path, help='plan.windows.json written by campaign_plan_v7.py')
    a.add_argument('--out', type=Path, required=True)
    r = sub.add_parser('run')
    r.add_argument('--plan', type=Path, required=True)
    r.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    if args.cmd == 'plan':
        if args.out.exists():
            p.error('Preserve previous plan')
        windows = json.loads(args.windows.read_text()) if args.windows else []
        plan = schedule(args.start, args.hours, args.per_family_per_day, windows)
        args.out.write_text(json.dumps(plan, indent=2) + '\n')
        print(json.dumps(dict(probes=len(plan['probes']), sha256=hashlib.sha256(args.out.read_bytes()).hexdigest())))
        return
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run(json.loads(args.plan.read_text()), args.out, stop=stop)


if __name__ == '__main__':
    main()
