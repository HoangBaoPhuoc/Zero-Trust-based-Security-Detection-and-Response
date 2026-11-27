#!/usr/bin/env python3
"""Freeze prospective sampling separately from model selection; verify before confirmation."""
import argparse
import hashlib
import json
from pathlib import Path
import time
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))


def digest(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def validate(plan):
    required={'version','role','start','end','background_intervals','attack_units','buffer_seconds',
              'target_fpr','minimum_bola_units','minimum_background_hours','seed','stopping_rule'}
    if set(plan)!=required or plan['version']!=1 or plan['role']!='prospective_confirmation':
        raise ValueError('Explicit prospective confirmation plan required')
    if plan['stopping_rule']!='fixed_schedule_no_optional_stopping': raise ValueError('Fixed stopping rule required')
    if not 0 < plan['target_fpr'] <= .01 or plan['buffer_seconds'] < 7500:
        raise ValueError('FPR/buffer outside proposal contract')
    if plan['minimum_bola_units']<100 or plan['minimum_background_hours']<150:
        raise ValueError('Proposal minima cannot be weakened')
    from audit_thesis_dataset import union_seconds
    background=[]
    for interval in plan['background_intervals']:
        if set(interval)!={'start','end','scenario_mix'} or not interval['scenario_mix']:
            raise ValueError('Declare representative background scenario mix')
        if not plan['start'] <= interval['start'] < interval['end'] <= plan['end']:
            raise ValueError('Background outside fixed schedule')
        background.append((interval['start'], interval['end']))
    if union_seconds(background)/3600 < plan['minimum_background_hours']:
        raise ValueError('Insufficient planned wall time after removing overlap')
    seen=set(); pairs={}; by_actor={}
    for unit in plan['attack_units']:
        required={'unit_id','pair_id','actor','workflow','variant_group','start','end','partition','reset_requirements'}
        if set(unit)!=required or unit['workflow'] not in ('vehicle_location','mechanic_report'):
            raise ValueError('Unsupported BOLA unit declaration')
        if not all(unit[k] for k in ['unit_id','pair_id','actor','variant_group','reset_requirements']):
            raise ValueError('Missing unit/pair/reset declaration')
        if unit['unit_id'] in seen: raise ValueError('Duplicate independent-unit declaration')
        seen.add(unit['unit_id'])
        if unit['partition']!='confirmation': raise ValueError('Development units forbidden in confirmation plan')
        if not plan['start'] <= unit['start'] < unit['end'] <= plan['end']:
            raise ValueError('Unit outside fixed schedule')
        pairs.setdefault(unit['pair_id'], set()).add(unit['partition'])
        by_actor.setdefault(unit['actor'],[]).append(unit)
    if len(seen)<plan['minimum_bola_units']: raise ValueError('Insufficient planned BOLA units')
    if not any(u['variant_group'].startswith('holdout:') for u in plan['attack_units']):
        raise ValueError('Predeclare manual holdout variants')
    for units in by_actor.values():
        ordered=sorted(units,key=lambda u:u['start'])
        if any(b['start']-a['end']<plan['buffer_seconds'] for a,b in zip(ordered,ordered[1:])):
            raise ValueError('Actor units overlap or lack preregistered history buffer')
    return dict(planned_bola_units=len(seen),planned_background_hours=union_seconds(background)/3600,
                independence_established=False,limits='Design units only; verify actual reset, representative background and QA after collection')


def freeze(plan,bundle,sources,out,now=None):
    now=time.time() if now is None else now
    summary=validate(plan)
    if plan['start']<=now: raise ValueError('Cannot preregister after collection begins')
    out=Path(out)
    if out.exists(): raise ValueError('Preserve previous freeze')
    source_paths=[Path(p).resolve() for p in sources]+[Path(__file__).resolve(),Path(bundle).resolve()]
    record=dict(format='confirmation-sampling-freeze-v1',frozen_at=now,plan=plan,
                source_sha256={str(p):digest(p) for p in source_paths},summary=summary)
    out.mkdir(parents=True)
    target=out/'sampling-freeze.json';target.write_text(json.dumps(record,indent=2,allow_nan=False)+'\n')
    (out/'sampling-freeze.sha256').write_text(digest(target)+'\n')
    return record


def verify(folder,actual_start):
    folder=Path(folder);target=folder/'sampling-freeze.json'
    if digest(target)!=(folder/'sampling-freeze.sha256').read_text().strip(): raise ValueError('Freeze digest mismatch')
    record=json.loads(target.read_text());validate(record['plan'])
    if not record['frozen_at'] < record['plan']['start'] <= actual_start < record['plan']['end']:
        raise ValueError('Actual collection is not within the prospective schedule')
    for path,expected in record['source_sha256'].items():
        if digest(path)!=expected: raise ValueError('Frozen implementation/model changed: '+path)
    return record


if __name__=='__main__':
    import sys
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',type=Path,required=True);p.add_argument('--model',type=Path,required=True)
    p.add_argument('--source',type=Path,action='append',required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();freeze(json.loads(a.plan.read_text()),a.model,a.source,a.out)
