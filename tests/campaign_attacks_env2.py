#!/usr/bin/env python3
"""SUPPLEMENTARY BOLA units for environment 2 (not part of the preregistered v8 confirmation campaign).

The confirmation analysis stays on the 100 verified units of results/campaign-v8-20261124T1132Z. This runner adds a
separately labelled attack set inside env2 so env2 holds both attacks and (hard) benign traffic. It reuses the v7 unit
adapter verbatim (fresh ordinary-user session, washout, verified unauthorized read) and the v7 pair construction.

Pairs: never-attacked pairs first (campaign_plan_v7 rounds 9-10, then the unused tail of round 8), then rounds 7, 6, 5
(flagged pair_seen_in_env1). Variants: 36 burst (train), 12 slow, 12 interleave (holdout; interleave never ran in env1).
Same-attacker spacing >= buffer + slot, global step 3900 s, like v7.

  python3 tests/campaign_attacks_env2.py plan --start <epoch> --out <dir>
  python3 tests/campaign_attacks_env2.py run  --plan <dir>/plan.json --out <dir>/exec      (env as for the v7 executor)
"""
import argparse
import json
import random
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_plan_v7 as v7

ENV1_DONE_UNITS = 100          # U001-U100 verified in campaign-v8-20261124T1132Z
STEP, SLOT, BUFFER, SEED = 3900, 1800, 7500, 20261129
VARIANTS = ['burst'] * 36 + ['slow'] * 12 + ['interleave'] * 12


def build(start):
    units, _ = v7.build(0)                      # v7 pair/workflow construction; v7 times are discarded
    n = len(v7.ACTORS)
    by_round = {}
    for i, u in enumerate(units):
        by_round.setdefault(i // n, []).append((i, u))
    picked = []
    for r in (9, 10, 8, 7, 6, 5):
        for i, u in by_round[r]:
            if i >= ENV1_DONE_UNITS or r < 8:
                picked.append((i, u))
    picked = picked[:len(VARIANTS)]
    rng = random.Random(SEED)
    variants = VARIANTS[:]
    rng.shuffle(variants)
    out, last_end, t = [], {}, start
    for k, ((i, u), variant) in enumerate(zip(picked, variants)):
        t = max(t, last_end.get(u['actor'], -1e18) + BUFFER) + rng.randrange(0, 600)
        group = ('train:' if variant == 'burst' else 'holdout:') + variant
        out.append(dict(unit_id='E2U%03d' % (k + 1), pair_id='%s->%s' % (u['actor'], u['victim']), actor=u['actor'],
                        victim=u['victim'], workflow=u['workflow'], variant_group=group, start=t, end=t + SLOT,
                        partition='supplementary_env2', source_v7_unit='U%03d' % (i + 1),
                        pair_seen_in_env1=i < ENV1_DONE_UNITS))
        last_end[u['actor']] = t + SLOT
        t += STEP
    return out


def cmd_plan(a):
    if a.out.exists():
        raise SystemExit('Preserve previous output')
    units = build(a.start)
    a.out.mkdir(parents=True)
    plan = dict(role='supplementary_env2', note=__doc__.split('\n\n')[0], start=a.start, end=units[-1]['end'],
                buffer_seconds=BUFFER, step_seconds=STEP, seed=SEED, units=units)
    (a.out / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n')
    (a.out / 'plan.victims.json').write_text(json.dumps({u['unit_id']: u['victim'] for u in units}, indent=2) + '\n')
    (a.out / 'plan.windows.json').write_text(json.dumps(v7.measurement_windows(units), indent=2) + '\n')
    import collections
    print(json.dumps(dict(units=len(units), variants=collections.Counter(u['variant_group'] for u in units),
                          workflows=collections.Counter(u['workflow'] for u in units),
                          fresh_pairs=sum(not u['pair_seen_in_env1'] for u in units),
                          start=time.strftime('%FT%TZ', time.gmtime(units[0]['start'])),
                          end=time.strftime('%FT%TZ', time.gmtime(units[-1]['end']))), indent=2))


def cmd_run(a):
    import campaign_adapter_v7 as adapter
    plan = json.loads(a.plan.read_text())
    a.out.mkdir(parents=True, exist_ok=False)
    ledger = a.out / 'ledger.jsonl'

    def log(**row):
        with ledger.open('a') as f:
            f.write(json.dumps(dict(row, t=time.time())) + '\n')
    log(event='start', plan=str(a.plan))
    for unit in sorted(plan['units'], key=lambda u: u['start']):
        now = time.time()
        if now > unit['end'] - 600:
            log(event='unit', unit_id=unit['unit_id'], status='skipped_late')
            continue
        if now < unit['start']:
            time.sleep(unit['start'] - now)
        log(event='unit_start', unit_id=unit['unit_id'])
        started = time.time()
        frozen = {k: unit[k] for k in ('unit_id', 'pair_id', 'actor', 'workflow', 'variant_group', 'start', 'end')}
        try:
            result = adapter.run_unit(frozen)
            log(event='unit', unit_id=unit['unit_id'], started=started, ended=time.time(), **result)
        except Exception as error:
            log(event='unit', unit_id=unit['unit_id'], started=started, ended=time.time(), status='aborted',
                reason=type(error).__name__, detail=str(error)[:200])
            traceback.print_exc()
    log(event='done')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest='cmd', required=True)
    q = s.add_parser('plan'); q.add_argument('--start', type=int, required=True); q.add_argument('--out', type=Path, required=True)
    q = s.add_parser('run'); q.add_argument('--plan', type=Path, required=True); q.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    cmd_plan(a) if a.cmd == 'plan' else cmd_run(a)


if __name__ == '__main__':
    main()
