#!/usr/bin/env python3
"""H5c: BOLA units against objects whose ownership evidence has EXPIRED (BFF grant TTL 1800 s, set outside this script).
docs/KE-HOACH-H5C-2026-12-13.md. 24 burst (train, 14 h) then 36 holdout units (15 slow, 15 interleave, 6 scan; test, 30 h).
mechanic_report units attack a report created >= 32 min earlier (prepared two units ahead); every 5th test unit is a
vehicle_location CONTROL where evidence stays present. Pairs are unique inside this round and prefer pairs unused in earlier
rounds (reuse of an earlier-round pair is flagged in the plan).
  plan --start <epoch> --out <dir>   |   run --plan <dir>/plan.json --out <dir>/exec"""
import glob
import json
import random
import sys
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_attacks_h5 as h5
import campaign_plan_v7 as v7

SEED, SLOT, TRAIN_STEP, TEST_STEP, TEST_AFTER = 20261214, 1800, 2100, 3000, 16 * 3600
PREP_LEAD = 2400                      # first unit: prepare its report this long before it starts


def earlier_pairs():
    used = set()
    root = Path(__file__).resolve().parent.parent / 'results'
    for f in glob.glob(str(root / 'campaign-h5*-*/attacks-supp/plan.json')) + glob.glob(str(root / 'campaign-v8-env2-*/attacks-supp/plan.json')):
        for u in json.load(open(f)).get('units', []):
            for v in u.get('victims') or [u['victim']]:
                used.add((u['actor'], v))
    return used


def build(start):
    rng = random.Random(SEED)
    actors = list(v7.ACTORS)
    holdout = ['slow'] * 15 + ['interleave'] * 15 + ['scan'] * 6
    rng.shuffle(holdout)
    variants = ['burst'] * 24 + holdout
    before = earlier_pairs()
    pairs = [(a, b) for a in actors for b in actors if a != b]
    rng.shuffle(pairs)
    used, out = set(), []
    for k, variant in enumerate(variants):
        actor = actors[k % len(actors)]
        free = [b for a, b in pairs if a == actor and (a, b) not in used]
        free.sort(key=lambda b: (actor, b) in before)             # stable: pairs never used before come first
        victims = free[:4] if variant == 'scan' else free[:1]
        if len(victims) < (4 if variant == 'scan' else 1):
            raise SystemExit('not enough unused pairs for ' + actor)
        used.update((actor, v) for v in victims)
        j = k - 24
        t = start + 600 + k * TRAIN_STEP if k < 24 else start + TEST_AFTER + 600 + j * TEST_STEP
        workflow = ('vehicle_location' if k % 2 else 'mechanic_report') if k < 24 else \
                   ('vehicle_location' if j % 5 == 4 else 'mechanic_report')
        out.append(dict(unit_id='H5U%03d' % (k + 1), pair_id='%s->%s' % (actor, victims[0]), actor=actor,
                        victim=victims[0], victims=victims, workflow=workflow,
                        variant_group=('train:' if variant == 'burst' else 'holdout:') + variant,
                        start=int(t), end=int(t) + SLOT, partition='supplementary_h5c', pair_seen_in_env1=False,
                        pair_used_in_earlier_round=any((actor, v) in before for v in victims)))
    return out


def run(plan_path, out):
    import campaign_adapter_h5c as adapter
    plan = json.loads(Path(plan_path).read_text())
    units = sorted(plan['units'], key=lambda u: u['start'])
    out = Path(out); out.mkdir(parents=True, exist_ok=False)
    ledger = out / 'ledger.jsonl'

    def log(**row):
        with ledger.open('a') as f:
            f.write(json.dumps(dict(row, t=time.time())) + '\n')

    def frozen(u): return {k: u[k] for k in ('unit_id', 'pair_id', 'actor', 'workflow', 'variant_group', 'start', 'end')}
    prepared = set()

    def ensure(i):
        if i >= len(units) or units[i]['unit_id'] in prepared:
            return
        u = units[i]
        try:
            made = adapter.prepare_unit(frozen(u))
            prepared.add(u['unit_id'])
            log(event='prepared', unit_id=u['unit_id'], objects=len(made))
        except Exception as error:
            log(event='prepare_failed', unit_id=u['unit_id'], reason=type(error).__name__, detail=str(error)[:200])
            traceback.print_exc()

    log(event='start', plan=str(plan_path))
    if time.time() < units[0]['start'] - PREP_LEAD:
        time.sleep(units[0]['start'] - PREP_LEAD - time.time())
    for i, unit in enumerate(units):
        ensure(i); ensure(i + 1)                       # next unit's report is created >= ~2 steps before its attack
        now = time.time()
        if now > unit['end'] - 600:
            log(event='unit', unit_id=unit['unit_id'], status='skipped_late')
            continue
        if now < unit['start']:
            time.sleep(unit['start'] - now)
        log(event='unit_start', unit_id=unit['unit_id'])
        started = time.time()
        try:
            result = adapter.run_unit(frozen(unit))
            log(event='unit', unit_id=unit['unit_id'], started=started, ended=time.time(), **result)
        except Exception as error:
            log(event='unit', unit_id=unit['unit_id'], started=started, ended=time.time(), status='aborted',
                reason=type(error).__name__, detail=str(error)[:200])
            traceback.print_exc()
    log(event='done')


if __name__ == '__main__':
    if sys.argv[1:2] == ['plan']:
        h5.build = build
        h5.main()
    else:
        a = sys.argv
        run(a[a.index('--plan') + 1], a[a.index('--out') + 1])
