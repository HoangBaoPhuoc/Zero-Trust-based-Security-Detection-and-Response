#!/usr/bin/env python3
"""H6 (15/12/2026): H5b-style round in a fresh deployment. Plan fixed BEFORE any data of this round exists.
Train phase (first 14 attack units, 6 burst/3 slow/3 interleave/2 scan, in the first ~8 h after START) is used to train and
choose thresholds; the model is frozen at START+12h. Test phase (86 units: 30 slow, 30 interleave, 4 scan, 22 burst, one per 2100 s) starts at
START+14h and is scored once. The attacking account keeps its normal background and hard-benign traffic (as H5b).
  plan --start <epoch> --out <dir>   |   run --plan <dir>/plan.json --out <dir>/exec"""
import random

import campaign_attacks_h5 as h5
import campaign_plan_v7 as v7

SEED, SLOT, TEST_AFTER = 20261215, 1800, 14 * 3600
TRAIN = ['burst'] * 6 + ['slow'] * 3 + ['interleave'] * 3 + ['scan'] * 2
TEST = ['slow'] * 30 + ['interleave'] * 30 + ['scan'] * 4 + ['burst'] * 22


def build(start):
    for attempt in range(1000):          # deterministic: first seed in SEED, SEED+1, ... whose victim pools suffice
        try:
            return _build(start, SEED + attempt)
        except AssertionError:
            continue
    raise SystemExit('no feasible plan')


def _build(start, seed):
    rng = random.Random(seed)
    actors = list(v7.ACTORS)
    train, test = list(TRAIN), list(TEST)
    rng.shuffle(train), rng.shuffle(test)
    variants = train + test
    pairs = [(a, b) for a in actors for b in actors if a != b]
    rng.shuffle(pairs)
    used, seen, out = set(), {}, []
    for k, variant in enumerate(variants):
        actor = actors[k % len(actors)]
        free = [b for a, b in pairs if a == actor and (a, b) not in used]
        victims = free[:4] if variant == 'scan' else free[:1]
        assert len(victims) == (4 if variant == 'scan' else 1), (actor, variant)
        used.update((actor, v) for v in victims)
        in_train = k < len(train)
        t = start + 300 + k * 1800 if in_train else start + TEST_AFTER + 600 + (k - len(train)) * 2100
        seen[variant] = seen.get(variant, 0) + 1
        out.append(dict(unit_id='H6U%03d' % (k + 1), pair_id='%s->%s' % (actor, victims[0]), actor=actor,
                        victim=victims[0], victims=victims,
                        workflow='vehicle_location' if (seen[variant] + (variant == 'interleave')) % 2 else 'mechanic_report',
                        variant_group=('train:' if variant == 'burst' else 'holdout:') + variant,   # prefix convention of the v7/H5 adapter
                        start=int(t), end=int(t) + SLOT, partition='supplementary_h6', pair_seen_in_env1=False))
    return out


if __name__ == '__main__':
    h5.build = build
    h5.main()
