#!/usr/bin/env python3
"""Plan and run the supplementary H5 attack set: 20 burst (train/val), 7 slow, 7 interleave, 6 scan (holdout/test).
docs/KE-HOACH-THU-BO-SUNG-2026-12-11.md.

  python3 tests/campaign_attacks_h5.py plan --start <epoch> --out <dir>
  python3 tests/campaign_attacks_h5.py run  --plan <dir>/plan.json --out <dir>/exec      (env as for the v7 executor)
"""
import json
import random
import sys

import campaign_adapter_h5 as adapter
import campaign_attacks_env2 as env2
import campaign_plan_v7 as v7

SEED, SLOT, TEST_AFTER = 20261211, 1800, 24 * 3600


def build(start):
    """start = beginning of TRAIN (after warm-up). 20 burst units spread over the 24 h train+val period, then 20 holdout
    units inside the following 12 h test period."""
    rng = random.Random(SEED)
    actors = list(v7.ACTORS)
    holdout = ['slow'] * 7 + ['interleave'] * 7 + ['scan'] * 6
    rng.shuffle(holdout)
    variants = ['burst'] * 20 + holdout
    pairs = [(a, b) for a in actors for b in actors if a != b]
    rng.shuffle(pairs)
    used, out = set(), []
    for k, variant in enumerate(variants):
        actor = actors[k % len(actors)]
        free = [b for a, b in pairs if a == actor and (a, b) not in used]
        victims = free[:4] if variant == 'scan' else free[:1]
        used.update((actor, v) for v in victims)
        t = start + 600 + k * 4200 if k < 20 else start + TEST_AFTER + 600 + (k - 20) * 2100
        group = ('train:' if variant == 'burst' else 'holdout:') + variant
        out.append(dict(unit_id='H5U%03d' % (k + 1), pair_id='%s->%s' % (actor, victims[0]), actor=actor,
                        victim=victims[0], victims=victims,
                        workflow=('vehicle_location' if k % 2 else 'mechanic_report') if k < 20 else
                        ('vehicle_location' if (holdout[:k - 20].count(variant) + (variant == 'interleave')) % 2 == 0
                         else 'mechanic_report'),
                        variant_group=group, start=int(t), end=int(t) + SLOT, partition='supplementary_h5', pair_seen_in_env1=False))
    return out


def main():
    if sys.argv[1:2] == ['plan']:
        env2.build = build
        env2.main()
        out = env2.Path(sys.argv[sys.argv.index('--out') + 1])
        plan = json.loads((out / 'plan.json').read_text())
        (out / 'plan.victims.json').write_text(json.dumps(
            {u['unit_id']: u['victims'] if u['variant_group'] == 'holdout:scan' else u['victim']
             for u in plan['units']}, indent=2) + '\n')
    else:
        sys.modules['campaign_adapter_v7'] = adapter       # env2.cmd_run imports the adapter by this name
        env2.main()


if __name__ == '__main__':
    main()
