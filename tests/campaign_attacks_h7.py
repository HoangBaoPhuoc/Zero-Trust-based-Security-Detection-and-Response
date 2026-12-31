#!/usr/bin/env python3
"""H7 attack plan (21/12/2026): ~26-hour round designed to validate Pure ML (no hard history rule, no bytes shortcut)
against 6 BOLA variants (`burst`, `slow`, `interleave`, `scan`, `single`, `repeated`) alongside H1-H5 + H6_shared_mechanic.

Splits (S = plan start, after 2 h warm-up):
  - Train+Val : S .. S+8h    (18 units, every 1500 s: 4 burst, 3 slow, 3 interleave, 2 scan, 3 single, 3 repeated)
  - Buffer    : S+8h .. S+10h (2 h unused buffer)
  - Test      : S+10h .. S+26h (36 units, every 1500 s: 6 burst, 6 slow, 6 interleave, 4 scan, 8 single, 6 repeated)

Invariant enforced: for every actor, consecutive units are separated by >= MIN_ACTOR_GAP (600 s) after the previous
unit's end so `uop_v8.request_labels()` never sees overlapping `[u_start-5, u_end+5]` windows for the same actor.

  python3 tests/campaign_attacks_h7.py plan --start <epoch> --out <dir>
  python3 tests/campaign_attacks_h7.py run  --plan <dir>/plan.json --out <dir>/exec
"""
import json
import random
import sys

import campaign_adapter_h7 as adapter
import campaign_attacks_env2 as env2
import campaign_plan_v7 as v7

SEED, SLOT, TEST_AFTER, MIN_ACTOR_GAP = 20261221, 1500, 10 * 3600, 600
TRAIN_BASE = ['burst'] * 4 + ['slow'] * 3 + ['interleave'] * 3 + ['scan'] * 2 + ['single'] * 3
TRAIN_REP = 3
TEST_BASE = ['burst'] * 6 + ['slow'] * 6 + ['interleave'] * 6 + ['scan'] * 4 + ['single'] * 8
TEST_REP = 6


def build(start):
    for attempt in range(500):
        try:
            return _build(start, SEED + attempt)
        except AssertionError:
            continue
    raise SystemExit('no feasible H7 plan')


def _build(start, seed):
    rng = random.Random(seed)
    actors = list(v7.ACTORS)
    tr_base, te_base = list(TRAIN_BASE), list(TEST_BASE)
    rng.shuffle(tr_base)
    rng.shuffle(te_base)

    tr_tail = tr_base[8:] + ['repeated'] * TRAIN_REP
    te_tail = te_base[15:] + ['repeated'] * TEST_REP
    rng.shuffle(tr_tail)
    rng.shuffle(te_tail)
    tr_vars = tr_base[:8] + tr_tail
    te_vars = te_base[:15] + te_tail

    pairs = [(a, b) for a in actors for b in actors if a != b]
    rng.shuffle(pairs)
    used_pairs = set()
    prior_single_pairs = []   # [(actor, victim, workflow, end_ts)] eligible for later `repeated` units
    used_for_repeat = set()
    last_end = {}
    seen, out = {}, []

    def add_phase(variants, base_t):
        for idx, variant in enumerate(variants):
            t = base_t + idx * SLOT
            if variant == 'repeated':
                elig = [x for x in prior_single_pairs
                        if (x[0], x[1], x[2]) not in used_for_repeat
                        and t >= last_end.get(x[0], -1e18) + MIN_ACTOR_GAP]
                assert elig, 'no cooled-down prior pair available for repeated unit'
                actor, victim, wf, _ = elig[0]
                used_for_repeat.add((actor, victim, wf))
                victims = [victim]
            else:
                # Pick next actor in round-robin that respects MIN_ACTOR_GAP and has enough unused victims
                need = 4 if variant == 'scan' else 1
                chosen = None
                for off in range(len(actors)):
                    cand = actors[(len(out) + off) % len(actors)]
                    if t < last_end.get(cand, -1e18) + MIN_ACTOR_GAP:
                        continue
                    free = [b for a, b in pairs if a == cand and (a, b) not in used_pairs]
                    if len(free) >= need:
                        chosen = (cand, free[:need])
                        break
                assert chosen is not None, 'no feasible actor/victims'
                actor, victims = chosen
                used_pairs.update((actor, v) for v in victims)
                seen[variant] = seen.get(variant, 0) + 1
                wf = 'vehicle_location' if (seen[variant] + (variant == 'interleave')) % 2 else 'mechanic_report'
                if variant != 'scan':
                    prior_single_pairs.append((actor, victims[0], wf, t + SLOT))

            uid = 'H7U%03d' % (len(out) + 1)
            group = ('train:' if variant == 'burst' else 'holdout:') + variant
            out.append(dict(
                unit_id=uid,
                pair_id=f'{actor}->{victims[0]}',
                actor=actor,
                victim=victims[0],
                victims=victims,
                workflow=wf,
                variant_group=group,
                start=int(t),
                end=int(t) + SLOT,
                partition='supplementary_h7',
                pair_seen_in_env1=False,
            ))
            last_end[actor] = int(t) + SLOT

    add_phase(tr_vars, start + 300)
    add_phase(te_vars, start + TEST_AFTER + 600)

    # Final invariant verification: no same-actor overlap & every repeated unit follows an earlier unit on same target
    by_actor = {}
    seen_targets = set()
    for u in out:
        prev_end = by_actor.get(u['actor'], -1e18)
        assert u['start'] >= prev_end + MIN_ACTOR_GAP, f"actor overlap on {u['unit_id']}"
        by_actor[u['actor']] = u['end']
        key = (u['actor'], u['victim'], u['workflow'])
        if u['variant_group'] == 'holdout:repeated':
            assert key in seen_targets, f"repeated unit {u['unit_id']} has no prior attack on {key}"
        elif u['variant_group'] != 'holdout:scan':
            seen_targets.add(key)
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
        sys.modules['campaign_adapter_v7'] = adapter
        env2.main()


if __name__ == '__main__':
    main()
