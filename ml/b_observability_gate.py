#!/usr/bin/env python3
"""Development-only signal audit: B differences are necessary, not proof of gain.

No model selection, threshold fitting or performance claim. Uses matched-pair
metadata only for auditing; it must never be part of model inputs.
"""
import argparse
from collections import Counter,defaultdict
import glob
import json
from pathlib import Path

import pandas as pd
import ab_features as ab


def signature(values):
    return tuple(None if pd.isna(v) else round(float(v),8) for v in values)


def distribution(rows,columns):
    counts=Counter(signature(values) for values in rows[columns].itertuples(index=False,name=None))
    n=sum(counts.values())
    return tuple((vector,round(count/n,8)) for vector,count in sorted(counts.items(),key=lambda item:repr(item[0])))


def audit(frame,plan,minimum_history=1800):
    required=set(ab.A_COLS+ab.B_CORE+['run_id','label','hist_sec'])
    missing=required-set(frame.columns)
    if missing:raise ValueError('Missing feature columns: '+str(sorted(missing)))
    forbidden={'owner','expected_label','verified_label','pair_id','episode_id','request_id','phase'}
    model_cols=set(ab.A_COLS+ab.B_CORE)
    if model_cols&forbidden:raise ValueError('Ground truth cannot be a feature')
    eligible=frame[(frame.hist_sec>=minimum_history)&frame.label.isin(['benign','attack'])]
    pairs=defaultdict(dict);errors=[];differences=[];familiarity={}
    for episode in plan:
        rows=eligible[eligible.run_id==episode['episode_id']]
        if rows.empty:
            errors.append('No complete eligible windows: '+episode['episode_id']);continue
        if not rows.label.eq(episode['label']).all():
            errors.append('Outcome mismatch: '+episode['episode_id']);continue
        pairs[episode['pair_id']][episode['label']]={'joint':distribution(rows,ab.B_CORE),
            'columns':{col:distribution(rows,[col]) for col in ab.B_CORE}}
        familiarity[episode['pair_id']]=(episode['familiarity'],episode['pattern'])
    for pid,arms in pairs.items():
        if set(arms)!= {'benign','attack'}:
            errors.append('Incomplete pair: '+pid);continue
        cols=[c for c in ab.B_CORE if arms['benign']['columns'][c]!=arms['attack']['columns'][c]]
        joint_diff=arms['benign']['joint']!=arms['attack']['joint']
        differences.append(dict(pair_id=pid,familiarity=familiarity[pid][0],pace=familiarity[pid][1],
                                different_B_columns=cols,joint_B_distribution_differs=joint_diff))
    feature_audit={c:dict(unique_nonmissing=int(eligible[c].nunique()),
        missing_fraction=float(eligible[c].isna().mean()) if len(eligible) else None) for c in ab.B_CORE}
    missing_B=[c for c in ab.B_CORE if c in ('b_pdp_deny_rate','b_xcloud_ratio')
               and (len(eligible)==0 or eligible[c].isna().mean()>.05)]
    if missing_B:errors.append('Incomplete B observation: '+','.join(missing_B))
    changed=sum(d['joint_B_distribution_differs'] for d in differences)
    status=('BLOCKED_DATA_QUALITY' if errors else
            'NO_PAIRED_B_SEPARATION_OBSERVED' if not changed else 'B_VARIATION_REQUIRES_HTTP_CONTROL')
    return dict(role='development_signal_audit_not_independent_confirmation',status=status,
        errors=errors,complete_pairs=len(differences),pairs_with_B_distribution_difference=changed,
        pair_differences=differences,B_feature_audit=feature_audit,
        A_preserved=list(ab.A_COLS),B_original=list(ab.B_CORE),
        proof_AB_exceeds_A=False,long_confirmation_ready=False,
        next_step=('Repair data/trace quality' if errors else
          'Do not assume more identical traffic or a larger model creates B information; examine new authoritative context' if not changed else
          'Compare strong HTTP route/history and matched-delay controls, missingness controls, then freeze a new independent experiment'),
        limits='Empirical distributions ignore temporal ordering; matching distributions do not prove global information-theoretic independence. Variation can be noise or HTTP redundancy; this audit never establishes model gain.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--features',required=True)
    p.add_argument('--plan',required=True,type=Path)
    p.add_argument('--out',required=True,type=Path)
    args=p.parse_args()
    if args.out.exists():p.error('Preserve previous audit')
    paths=sorted(glob.glob(args.features))
    if not paths:p.error('No matched feature tables')
    frame=pd.concat([pd.read_csv(path) for path in paths],ignore_index=True)
    result=audit(frame,json.loads(args.plan.read_text()))
    result['input_sha256']={str(path):ab.sha256(path) for path in [*paths,args.plan]}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2))
    if result['errors']:raise SystemExit(2)
