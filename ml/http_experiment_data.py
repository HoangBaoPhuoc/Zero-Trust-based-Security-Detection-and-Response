#!/usr/bin/env python3
"""Prepare source-verified, HTTP-only controls for the corrected BOLA experiment."""
import argparse
from bisect import bisect_left
from collections import defaultdict
import json
from pathlib import Path

import pandas as pd

import ab_features as ab
import feature_contract as fc
from features import collection_quality

FORMAT = 'bola-http-controls-v1'
STRONG = ['hc_n_route', 'hc_route_entropy', 'hc_route_unseen_30m', 'hc_route_unseen_2h',
          'hc_objects_prior_30m', 'hc_objects_prior_2h', 'hc_objects_unseen_30m',
          'hc_objects_unseen_2h', 'hc_frac_objects_unseen_30m', 'hc_frac_objects_unseen_2h',
          'hc_identity_fraction', 'hc_community_fraction', 'hc_workshop_fraction']
RECIPES = {'A': fc.A_COLS, 'A+B': fc.A_COLS + fc.B_COLS,
           'A_strong': fc.A_COLS + STRONG, 'A_strong+B': fc.A_COLS + STRONG + fc.B_COLS}


def code_hashes():
    here = Path(__file__).resolve().parent
    return {name: ab.sha256(here/name) for name in
            ['http_experiment_data.py', 'feature_contract.py', 'ab_features.py', 'features_v2.py',
             'features.py', 'matched_features_v2.py', 'request_origin_labels.py',
             '../tests/collection_quality.py', '../tests/thesis_collection_v4.py']}


def semantic_schema():
    return dict(format=FORMAT, base_schema=fc.SCHEMA, A=list(fc.A_COLS), B=list(fc.B_COLS),
                strong_HTTP=STRONG, recipes=RECIPES, window_seconds=300, step_seconds=60,
                code_sha256=code_hashes())


def controls(events, start, end):
    """Half-open intervals. Previous history ends at window_start, never at end."""
    http = fc.canonical([e for e in events if e['stream']=='envoy' and start-7200<=e['ts']<end])
    current = [e for e in http if start<=e['ts']<end]
    prior30 = [e for e in http if start-1800<=e['ts']<start]
    prior2h = [e for e in http if e['ts']<start]
    def routes(seq):
        return [(e.get('method',''), fc.normalized_path(e.get('path',''))) for e in seq]
    def objects(seq):
        return set().union(*(fc.object_ids(e.get('path','')) for e in seq)) if seq else set()
    route = routes(current); unique = set(route); obj = objects(current)
    old30, old2h = objects(prior30), objects(prior2h)
    new30, new2h = obj-old30, obj-old2h
    result = dict(hc_n_route=len(unique), hc_route_entropy=fc.entropy(route),
        hc_route_unseen_30m=len(unique-set(routes(prior30))),
        hc_route_unseen_2h=len(unique-set(routes(prior2h))),
        hc_objects_prior_30m=len(old30), hc_objects_prior_2h=len(old2h),
        hc_objects_unseen_30m=len(new30), hc_objects_unseen_2h=len(new2h),
        hc_frac_objects_unseen_30m=len(new30)/len(obj) if obj else 0.,
        hc_frac_objects_unseen_2h=len(new2h)/len(obj) if obj else 0.)
    for prefix in ('identity','community','workshop'):
        result['hc_'+prefix+'_fraction'] = sum(fc.normalized_path(e.get('path','')).startswith('/'+prefix+'/')
                                               for e in current)/len(current) if current else 0.
    return result


def prepare(dataset, out):
    dataset, out = Path(dataset), Path(out)
    if out.exists(): raise ValueError('Preserve earlier output; choose a new directory')
    schema = json.loads((dataset/'feature-schema.json').read_text())
    if schema['format']!=fc.SCHEMA or schema['A']!=fc.A_COLS or schema['B_original']!=fc.B_COLS:
        raise ValueError('Incompatible base feature schema')
    for source, digest in schema['source_sha256'].items():
        if ab.sha256(source)!=digest: raise ValueError('Base source changed: '+source)
    quality = json.loads((dataset/'collection-quality.json').read_text())
    audit = json.loads((dataset/'dataset-audit.json').read_text())
    if quality.get('passed') is not True or audit.get('trace_quality',{}).get('passed') is not True:
        raise ValueError('Collection and trace quality must pass')
    # Recover the exact ledger and plan; do not guess from output directory names.
    ledger = dataset.parent/'traffic/requests.jsonl'
    planfile = ledger.parent/'plan.json'
    if not ledger.exists() or ab.sha256(ledger)!=audit['request_ledger_sha256']:
        raise ValueError('Cannot verify request ledger beside dataset')
    plan = json.loads(planfile.read_text())
    ledger_rows=[json.loads(line) for line in ledger.read_text().splitlines() if line.strip()]
    if not collection_quality.validate(ledger_rows,plan)['passed']:
        raise ValueError('Ledger/plan no longer passes collection quality')
    namespace=ab.sha256(ledger)[:16]+':'
    episodes = {e['episode_id']:e for e in plan}
    if len(episodes)!=len(plan): raise ValueError('Duplicate episode ID')
    paths = sorted((dataset/'features').glob('*.csv.gz'))
    if not paths: raise ValueError('No corrected feature tables')
    frame = pd.concat([pd.read_csv(p,keep_default_na=False,na_values=['nan','NaN']) for p in paths],ignore_index=True)
    for col in ('run_id','scenario','variant_group'): frame[col]=frame[col].astype(object).fillna('').astype(str)
    by = defaultdict(list); inputs = paths+[dataset/'feature-schema.json',dataset/'collection-quality.json',
                                              dataset/'dataset-audit.json',ledger,planfile]
    for path in sorted((dataset/'events').glob('*.jsonl.gz')):
        meta = path.with_name(path.name.removesuffix('.jsonl.gz')+'.meta.json')
        record = json.loads(meta.read_text())
        if record['cache_sha256']!=ab.sha256(path): raise ValueError('Cache digest mismatch')
        inputs.extend([path,meta])
        for event in ab.read_cache(path):
            if event['stream']=='envoy': by[event['entity']].append(event)
    if not by: raise ValueError('Missing HTTP event history')
    for entity in by: by[entity]=fc.canonical(by[entity])
    timestamps={entity:[e['ts'] for e in events] for entity,events in by.items()}
    values=[]; pair_ids=[]
    for row in frame.itertuples(index=False):
        times=timestamps[row.entity]
        events=by[row.entity][bisect_left(times,row.window_start-7200):bisect_left(times,row.window_end)]
        values.append(controls(events,row.window_start,row.window_end))
        if row.run_id:
            ep=episodes.get(row.run_id)
            if not ep or ep['actor']!=row.entity or ep['label']!=row.label:
                raise ValueError('Feature window does not match episode plan')
            pair_ids.append(namespace+ep['pair_id'])
        else: pair_ids.append('')
    frame[STRONG]=pd.DataFrame(values,index=frame.index)[STRONG]
    frame['pair_id']=pair_ids  # split/bootstrap metadata only; excluded by model allowlists
    frame['run_id']=frame.run_id.map(lambda value: namespace+value if value else '')
    out.mkdir(parents=True)
    table=out/'features.csv.gz';frame.to_csv(table,index=False)
    result=dict(semantic_schema(), role='matched_development_pilot_not_confirmation',
                label_contract=audit.get('label_contract','legacy-success-only'),
                availability_verified=False, background_hours_verified=False,
                input_sha256={str(p.resolve()):ab.sha256(p) for p in inputs},
                table_sha256=ab.sha256(table), rows=len(frame),
                matched_pair_count=len({p for p in pair_ids if p}),
                limits='Event-time HTTP controls; ingestion/arrival-time deadline not yet verified. No authenticated rights evidence or ground-truth metadata in model inputs.')
    (out/'schema.json').write_text(json.dumps(result,indent=2))
    return result


def load(dataset):
    dataset=Path(dataset); schema=json.loads((dataset/'schema.json').read_text())
    if any(schema.get(k)!=v for k,v in semantic_schema().items()):
        raise ValueError('Incompatible experiment schema or source version')
    if ab.sha256(dataset/'features.csv.gz')!=schema['table_sha256']:
        raise ValueError('Feature table digest mismatch')
    for path,digest in schema['input_sha256'].items():
        if ab.sha256(path)!=digest: raise ValueError('Dataset provenance changed: '+path)
    frame=pd.read_csv(dataset/'features.csv.gz')
    for col in ('pair_id','run_id','scenario','variant_group'):
        if col in frame: frame[col]=frame[col].astype(object).fillna('').astype(str)
    return frame,schema


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();print(json.dumps(prepare(a.dataset,a.out),indent=2))
