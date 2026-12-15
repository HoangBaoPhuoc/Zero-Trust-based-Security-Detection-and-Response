#!/usr/bin/env python3
"""H5b: H5 attack set where the attacking account KEEPS its normal background and hard-benign traffic (the H5 round
paused it, which made attack windows unrealistically quiet). Same adapter and variants as H5; only the plan differs:
12 burst (train, 6 h), then 7 slow, 7 interleave, 6 scan (test, 12 h).
  plan --start <epoch> --out <dir>   |   run --plan <dir>/plan.json --out <dir>/exec"""
import random
import sys

import campaign_attacks_h5 as h5
import campaign_plan_v7 as v7

SEED, SLOT, TEST_AFTER = 20261213, 1800, 6 * 3600


def build(start):
    rng = random.Random(SEED)
    actors = list(v7.ACTORS)
    holdout = ['slow'] * 7 + ['interleave'] * 7 + ['scan'] * 6
    rng.shuffle(holdout)
    variants = ['burst'] * 12 + holdout
    pairs = [(a, b) for a in actors for b in actors if a != b]
    rng.shuffle(pairs)
    used, seen, out = set(), {}, []
    for k, variant in enumerate(variants):
        actor = actors[k % len(actors)]
        free = [b for a, b in pairs if a == actor and (a, b) not in used]
        victims = free[:4] if variant == 'scan' else free[:1]
        used.update((actor, v) for v in victims)
        t = start + 300 + k * 1800 if k < 12 else start + TEST_AFTER + 600 + (k - 12) * 2100
        seen[variant] = seen.get(variant, 0) + 1
        out.append(dict(unit_id='H5U%03d' % (k + 1), pair_id='%s->%s' % (actor, victims[0]), actor=actor,
                        victim=victims[0], victims=victims,
                        workflow='vehicle_location' if (seen[variant] + (variant == 'interleave')) % 2 else 'mechanic_report',
                        variant_group=('train:' if variant == 'burst' else 'holdout:') + variant,
                        start=int(t), end=int(t) + SLOT, partition='supplementary_h5b', pair_seen_in_env1=False))
    return out


if __name__ == '__main__':
    h5.build = build
    h5.main()
