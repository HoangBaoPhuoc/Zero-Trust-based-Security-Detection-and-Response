#!/usr/bin/env python3
"""Fixed-parameter historical diagnosis after restoring public HTTP object IDs.

Never reads fresh confirmation. This repairs an input definition, not the
historical missing same-workflow negatives. No winner is selected or deployed.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path

import numpy as np
import pandas as pd

import ab_features as ab
import evaluate_ab as experiment
import evaluate as ev
from matched_features_v2 import object_ids
from object_context import IntervalObjects,add_object_context,CONTEXT_A


def run(out):
    if out.exists():raise ValueError('Preserve previous diagnosis')
    root=Path('results/ab-development-20261114')
    protocol=json.loads((root/'evaluation/protocol.json').read_text())
    protocol['role']='historical_object_definition_diagnosis_not_confirmation'
    protocol['primary_AB_recipe']='A+B_proposal'
    frame,paths=experiment.load_tables(str(root/'features/*.csv.gz'),'c0022')
    events=[];caches=[]
    for path in sorted((root/'events').glob('*.jsonl.gz')):
        if path.name[:5]>'c0022':continue
        caches.append(path)
        for event in ab.read_cache(path):
            if event['stream']=='envoy':events.append((event['ts'],event['entity'],object_ids(event['path'])))
    grouped=defaultdict(list)
    for ts,entity,objs in events:grouped[entity].append((ts,objs))
    before=frame[ab.B_CORE].copy();values={}
    for entity,windows in frame.groupby('entity'):
        seq=sorted(grouped[entity],key=lambda r:r[0]);first={}
        for ts,objs in seq:
            for obj in objs:first.setdefault(obj,ts)
        interval=IntervalObjects([t for t,_ in seq],[o for _,o in seq])
        for index,row in windows.sort_values('window_start').iterrows():
            current=interval.advance(row.window_start,row.window_end)
            new=sum(first[obj]>=row.window_start for obj in current)
            values[index]=(len(current),new,new/max(len(current),1))
    frame[['n_obj','n_obj_new','frac_obj_new']]=pd.DataFrame.from_dict(values,orient='index').reindex(frame.index)
    assert before.equals(frame[ab.B_CORE]), 'B must remain unchanged in this isolated HTTP definition audit'
    frame=add_object_context(frame,events)
    out.mkdir(parents=True)
    frame.to_csv(out/'features.csv.gz',index=False)
    configs={
        'A':ab.A_COLS,
        'A+B_proposal':ab.A_COLS+ab.B_CORE,
        'A_object_history':ab.A_COLS+CONTEXT_A,
        'A_object_history+B_core':ab.A_COLS+CONTEXT_A+ab.B_CORE,
    }
    experiment.CONFIGS=configs
    params=json.loads(Path(protocol['hyperparameters_file']).read_text())
    result=dict(role='historical_development_only',confirmation_complete=False,
        change='Only HTTP object counts restored opaque public IDs; same labels/splits/params and B',
        limitation='Object-history comparator is not a substitute for the full route/matched-delay controls; missing same-workflow legitimate data still unresolved',
        protocol=protocol,configs=configs,scopes={},B_unchanged=True)
    for scope in ['same-user','user']:
        r=experiment.run_scope(frame,scope,protocol,params,out/scope)
        if 'results' in r:
            predictions=pd.read_csv(out/scope/'selection_predictions.csv.gz')
            selection=frame[frame.chunk.isin(protocol['selection_chunks']) & frame.run_id.fillna('').astype(str).notna()].copy()
            # Align by full window identity rather than relying on filtered frame positions.
            keys=['chunk_id','entity','window_start','window_end']
            selected=predictions.merge(frame.drop(columns=['y']),on=keys,how='left',validate='one_to_one',suffixes=('','_source'))
            selected['hour_block']=(selected.window_start//protocol['negative_bootstrap_block_seconds']).astype(int)
            ci=ev.block_bootstrap_diff(selected,predictions['A_object_history+B_core'].to_numpy(),
                                       predictions['A_object_history'].to_numpy(),1000)
            r['ci_B_minus_object_history_control']=ci
            r['B_exceeds_object_history_control']=bool(ci and ci[0]>0)
        result['scopes'][scope]=r
    sources=[Path(__file__),Path('ml/matched_features_v2.py'),Path('ml/object_context.py'),
        Path('ml/ab_features.py'),Path('ml/features_v2.py'),Path('ml/evaluate_ab.py'),
        Path('ml/evaluate.py'),Path('ml/develop_candidate.py'),Path('tests/runs.jsonl'),
        Path(protocol['hyperparameters_file'])]+paths+caches
    result['input_sha256']={str(p):ab.sha256(p) for p in sources}
    (out/'result.json').write_text(json.dumps(result,indent=2))
    lines=['# HTTP object definition repair — historical development only','',
        'Restored opaque public IDs to HTTP A; original B and fixed params/splits unchanged. No fresh confirmation read.','']
    for scope,r in result['scopes'].items():
        lines += [scope,'','| Recipe | PR-AUC | Recall | FPR | CI vs base A |','|---|---:|---:|---:|---|']
        for name,m in r.get('results',{}).items():
            lines.append(f"| {name} | {m['pr_auc']:.4f} | {m['recall']:.4f} | {m['fpr']:.4%} | {m.get('ci_pr_auc_minus_A','')} |")
        lines += ['',f"CI B beyond object-history HTTP control: {r.get('ci_B_minus_object_history_control')}",'']
    lines += ['Any apparent gain here is exploratory, not a guarantee or independent acceptance result.',
              'The old dataset still lacks legitimate location reads for the attacker pool.']
    (out/'report.md').write_text('\n'.join(lines))
    print('\n'.join(lines),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',required=True,type=Path)
    run(p.parse_args().out)
