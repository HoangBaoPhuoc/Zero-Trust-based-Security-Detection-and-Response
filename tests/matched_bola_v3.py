#!/usr/bin/env python3
"""Counterbalanced matched pilot; delegates verified transport to frozen v2."""
import argparse
import json
from pathlib import Path
import random
from unittest.mock import patch

import matched_bola_v2 as base

_VALIDATE=base.make_plan


def make_plan(protocol):
    _VALIDATE(protocol)
    if protocol['workflows']!=['vehicle_location']:
        raise ValueError('v3 primary requires vehicle workflow; report needs separate rights feasibility')
    actors=protocol['actors'];patterns=list(protocol['patterns'])
    if len(actors)%len(patterns):
        raise ValueError('First-read pace assignment must be balanced across actors')
    rng=random.Random(protocol['seed'])
    assigned=actors.copy();rng.shuffle(assigned)
    first_pattern={actor:patterns[i%len(patterns)] for i,actor in enumerate(assigned)}
    plan=[]
    for familiarity in ['first_direct_read','previously_read']:
        pairs=[]
        for i,actor in enumerate(actors):
            foreign=actors[(i+1)%len(actors)]
            paces=[first_pattern[actor]] if familiarity=='first_direct_read' else patterns
            for pace in paces:
                pair_id=f'vehicle_location:{familiarity}:{pace}:{actor}'
                arms=['benign','attack'];rng.shuffle(arms)
                pairs.append([dict(pair_id=pair_id,episode_id=pair_id+':'+arm,actor=actor,
                    owner=actor if arm=='benign' else foreign,label=arm,workflow='vehicle_location',
                    pattern=pace,variant_group=('holdout:' if pace in protocol['holdout_patterns'] else 'train:')+pace,
                    intervals=protocol['patterns'][pace],request_count=protocol['requests_per_episode'],
                    distinct_objects=1,familiarity=familiarity,
                    expected_new_objects=int(familiarity=='first_direct_read')) for arm in arms])
        rng.shuffle(pairs)
        plan.extend(episode for pair in pairs for episode in pair)
    return plan


def run(protocol,config,out):
    with patch.object(base,'make_plan',make_plan):
        return base.run(protocol,config,out)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--protocol',type=Path,default=Path('docs/MATCHED-BOLA-V3-2026-11-15.json'))
    p.add_argument('--config',type=Path)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--plan-only',action='store_true')
    args=p.parse_args();protocol=json.loads(args.protocol.read_text())
    if args.out.exists():p.error('Preserve previous experiment')
    if args.plan_only:
        args.out.mkdir(parents=True)
        (args.out/'plan.json').write_text(json.dumps(make_plan(protocol),indent=2))
        print('PLAN_ONLY; no traffic generated')
    else:
        if not args.config:p.error('--config required')
        try:
            result=run(protocol,json.loads(args.config.read_text()),args.out)
            result['role']='counterbalanced_matched_v3_feasibility_only'
            (args.out/'pilot.json').write_text(json.dumps(result,indent=2))
            print(json.dumps(result,indent=2))
        except Exception as error:
            args.out.mkdir(parents=True,exist_ok=True)
            (args.out/'failure.json').write_text(json.dumps(dict(status='FAILED_OR_BLOCKED',reason=str(error)),indent=2))
            raise
