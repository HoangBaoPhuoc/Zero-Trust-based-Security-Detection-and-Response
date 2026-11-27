#!/usr/bin/env python3
"""Deterministic collection schedule for campaign v7 (v6 PDP). Copy of v5 with one more holdout variant: rounds 9-10 are
`interleave` (attacker's reads of the victim object are interleaved with reads of its own object). Draft; freezing is a separate step.

12 ordinary actors with one owned vehicle each give 132 ordered (attacker, victim) pairs. Each ordered pair is ONE
unit (never repeated, never replaced): repeating a pair is not an independent object-level case. Workflow
(vehicle_location | mechanic_report) and variant (burst = train, slow = holdout) are cycled so every attacker gets a
balanced mix. Analysis split by TIME (proposal Buoc 4, single campaign): rounds 0-3 burst = FIT, round 4 burst = CALIBRATION,
round 5 burst = TEST (seen variant), rounds 6-10 slow = TEST (unseen holdout variant); a buffer gap >= 7500 s separates blocks.
`partition='confirmation'` is only the executor's schedule label. Units run one at a time (the executor is single-threaded); the same attacker is separated by far more
than the 7500 s history buffer. Background must cover >=150 h wall-clock (union), declared with its scenario mix.

  python3 tests/campaign_plan_v5.py --start <epoch> --out docs/CONFIRMATION-PLAN-V5-DRAFT.json
"""
import argparse
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import confirmation_plan as cp

ACTORS = ['victim%02d' % i for i in range(1, 13)]
BLOCKS = {0: 'fit', 1: 'fit', 2: 'fit', 3: 'fit', 4: 'calibration', 5: 'test_seen'}      # rounds 6-10 -> test_unseen
BLOCK_END_ROUNDS = (3, 4, 5)
GAP_EXTRA = 8000
SCENARIO_MIX = ['load', 'n1_hard_benign', 'n2_noise']
RESETS = ['fresh_bff_session', 'washout_before_measurement', 'ordinary_user_role_proof', 'first_contact_attacker_victim']
SLOT, STEP, WARMUP, WINDOW_HOURS, SEED = 1800, 3900, 7200, 172, 23520414


def build(start, actors=ACTORS, seed=SEED, slot=SLOT, step=STEP, warmup=WARMUP, window_hours=WINDOW_HOURS):
    rng = random.Random(seed)
    n = len(actors)
    per_attacker = {i: [(i + k) % n for k in range(1, n)] for i in range(n)}      # every ordered pair once
    rounds = []
    for k in range(n - 1):
        for _ in range(10000):
            order = list(range(n)); rng.shuffle(order)
            if not rounds:
                break
            prev = {a: p for p, a in enumerate(rounds[-1])}
            if all(order.index(a) + n - prev[a] >= 4 for a in range(n)):      # same attacker >=4 slots apart across rounds
                break
        else:
            raise RuntimeError('Could not build a round order with enough attacker spacing')
        rounds.append(order)
    units, k, extra = [], 0, 0
    for r, order in enumerate(rounds):
        pattern = 'burst' if r <= 5 else ('slow' if r <= 8 else 'interleave')
        for a in order:
            v = per_attacker[a][r]
            workflow = 'vehicle_location' if (r + a) % 2 == 0 else 'mechanic_report'
            t0 = start + warmup + k * step + extra + rng.randrange(0, 600)
            units.append(dict(unit_id='U%03d' % (k + 1), pair_id='%s->%s' % (actors[a], actors[v]), actor=actors[a],
                              workflow=workflow, variant_group=('holdout:' if pattern != 'burst' else 'train:') + pattern,
                              start=t0, end=t0 + slot, partition='confirmation', reset_requirements=list(RESETS),
                              victim=actors[v]))
            k += 1
        if r in BLOCK_END_ROUNDS:
            extra += GAP_EXTRA
    return units, start + window_hours * 3600


def measurement_windows(attack_units, span=1200):
    """Per-attacker windows the background generator must not log that actor in during.

    The adapter's real timeline is login + dashboard + 360 s washout + the reads (about 8-11 min; a mechanic unit adds the
    victim's setup). `span` is a conservative cap from the unit's scheduled start, shorter than the 1800 s unit slot."""
    return [dict(actor=u['actor'], start=u['start'], end=u['start'] + span) for u in attack_units]


def split_of(unit_id, units):
    """Analysis block of a unit (sidecar only; not part of the frozen unit schema)."""
    r = (int(unit_id[1:]) - 1) // len(ACTORS)
    return BLOCKS.get(r, 'test_unseen')


def plan(start, **kw):
    units, end = build(start, **kw)
    attack = [{k: v for k, v in u.items() if k != 'victim'} for u in units]      # frozen schema has no victim field
    p = dict(version=1, role='prospective_confirmation', start=start, end=end,
             background_intervals=[dict(start=start, end=end, scenario_mix=list(SCENARIO_MIX))],
             attack_units=attack, buffer_seconds=7500, target_fpr=0.01, minimum_bola_units=100,
             minimum_background_hours=150, seed=SEED, stopping_rule='fixed_schedule_no_optional_stopping')
    return p, {u['unit_id']: u['victim'] for u in units}


if __name__ == '__main__':
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument('--start', type=int, required=True); a.add_argument('--out', type=Path, required=True)
    args = a.parse_args()
    p, victims = plan(args.start)
    summary = cp.validate(p)
    if args.out.exists():
        raise SystemExit('Preserve previous output')
    args.out.write_text(json.dumps(p, indent=2) + '\n')
    args.out.with_suffix('.victims.json').write_text(json.dumps(victims, indent=2) + '\n')
    args.out.with_suffix('.windows.json').write_text(json.dumps(measurement_windows(p['attack_units']), indent=2) + '\n')
    args.out.with_suffix('.split.json').write_text(json.dumps({u['unit_id']: split_of(u['unit_id'], p['attack_units'])
                                                              for u in p['attack_units']}, indent=2) + '\n')
    print(json.dumps(summary, indent=2))
