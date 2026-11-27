#!/usr/bin/env python3
"""Schema-checked development, frozen confirmation and batch shadow scoring.

No automatic model selection/deployment. Protocol partitions reference separate
prepared dataset directories. Confirmation is never opened during development.
"""
import argparse
import json
from importlib.metadata import version
from pathlib import Path
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_curve
from xgboost import XGBClassifier, DMatrix

import ab_features as ab
import http_experiment_data as data

COVERAGE=['qa_decision_coverage','qa_principal_coverage','qa_cloud_coverage']
BASELINES=['rule_n_obj','rule_n_obj_new','rule_object_density','rule_pdp_deny']
PARAMS=dict(n_estimators=100,max_depth=3,learning_rate=.05,min_child_weight=1,
            subsample=1.,colsample_bytree=1.,reg_lambda=1.)


def runtime_versions():
    return {name:version(name) for name in ('numpy','pandas','scikit-learn','xgboost','joblib')}


def implementation_hash():
    return ab.sha256(__file__)


def validate_protocol(p):
    required={'role','partitions','minimum_history_seconds','buffer_seconds','target_fpr',
              'bootstrap_block_seconds','bootstrap_repeats','seed','xgboost_params'}
    if set(p)!=required or p['role']!='development_only':
        raise ValueError('Explicit development-only protocol required; no confirmation paths permitted')
    if set(p['partitions'])!={'fit','calibration','selection'}:
        raise ValueError('Need fit/calibration/selection, with separate prepared dataset directories')
    if any(not isinstance(v,list) or not v or any(not isinstance(x,str) for x in v)
           for v in p['partitions'].values()): raise ValueError('Empty or invalid partition datasets')
    paths=[str(Path(v).resolve()) for seq in p['partitions'].values() for v in seq]
    if len(paths)!=len(set(paths)): raise ValueError('Dataset reused across partitions')
    for key in ('minimum_history_seconds','buffer_seconds','target_fpr','bootstrap_block_seconds','bootstrap_repeats','seed'):
        if isinstance(p[key],bool) or not isinstance(p[key],(int,float)) or not np.isfinite(p[key]):
            raise ValueError('Protocol numeric values must be finite: '+key)
    if not isinstance(p['bootstrap_repeats'],int): raise ValueError('Integer bootstrap repetitions required')
    if p['minimum_history_seconds']<7200 or p['buffer_seconds']<7500:
        raise ValueError('Strong HTTP controls require 2h history and declared >=7500s buffers')
    if p['bootstrap_block_seconds']<7500 or p['bootstrap_repeats']<100:
        raise ValueError('Need >=7500s bootstrap blocks and >=100 repetitions')
    if not 0<p['target_fpr']<=.01: raise ValueError('Target FPR must be >0 and <=1%')
    if set(p['xgboost_params'])!=set(PARAMS): raise ValueError('Unexpected XGBoost parameter keys')
    if not isinstance(p['seed'],int) or not 0<=p['seed']<2**32: raise ValueError('Valid integer seed required')


def load_partition(paths):
    frames=[];sources={};schemas=[]
    for path in paths:
        frame,schema=data.load(path)
        frame=frame.copy();frame['dataset']=str(Path(path).resolve())
        frames.append(frame);schemas.append(schema)
        for name in ('features.csv.gz','schema.json'):
            p=Path(path)/name;sources[str(p.resolve())]=ab.sha256(p)
    return pd.concat(frames,ignore_index=True),sources,schemas


def label_contract(schemas):
    modes={s.get('label_contract','legacy-success-only') for s in schemas}
    if len(modes)!=1 or not modes <= {'legacy-success-only','request-origin-v4'}:
        raise ValueError('Do not mix request-origin and success-only ground truth')
    return next(iter(modes))


def validate_rows(frame):
    required=set(data.RECIPES['A_strong+B']+COVERAGE+['chunk_id','entity','window_start','window_end',
                  'label','scenario','variant_group','run_id','pair_id','hist_sec','qa_n_http'])
    if required-set(frame): raise ValueError('Missing required columns: '+str(sorted(required-set(frame))))
    keys=['entity','window_start','window_end']
    if frame.duplicated(keys).any(): raise ValueError('Duplicate entity/window across datasets')
    for col in ('window_start','window_end','hist_sec','qa_n_http'):
        if not np.isfinite(frame[col].to_numpy(float)).all(): raise ValueError('Nonfinite metadata: '+col)
    if not (frame.window_end-frame.window_start).eq(300).all(): raise ValueError('Window must be 300 seconds')
    if not (frame.window_end%60).eq(0).all(): raise ValueError('Window grid must be 60 seconds')
    if (frame.hist_sec<0).any() or (frame.qa_n_http<0).any(): raise ValueError('Invalid history/HTTP count')
    if not frame.label.isin(['benign','attack','attack_idle']).all(): raise ValueError('Unknown window label')
    attacks=frame.label.eq('attack')
    if not frame.loc[attacks,'scenario'].eq('bola').all(): raise ValueError('Only BOLA may be positive')
    if (frame.loc[attacks,'run_id'].eq('') | frame.loc[attacks,'pair_id'].eq('')).any():
        raise ValueError('Attack missing episode/pair metadata')
    if not frame.loc[attacks,'variant_group'].str.startswith(('train:','holdout:')).all():
        raise ValueError('Unknown attack variant')
    features=frame[data.RECIPES['A_strong+B']].to_numpy(float)
    if np.isinf(features).any(): raise ValueError('Infinite model feature')


def check_splits(parts,buffer):
    prior=None;pair_partition={}
    for name,frame in parts.items():
        validate_rows(frame)
        if frame.empty: raise ValueError('Empty partition: '+name)
        start,end=float(frame.window_start.min()),float(frame.window_end.max())
        if prior is not None and start-prior<buffer:
            raise ValueError('Temporal ordering/buffer violation: '+name)
        prior=end
        for pair in set(frame.pair_id)-{''}:
            if pair in pair_partition: raise ValueError('Matched pair crosses partitions: '+pair)
            pair_partition[pair]=name
    allrows=pd.concat(parts.values(),ignore_index=True)
    if allrows.duplicated(['entity','window_start','window_end']).any():
        raise ValueError('Duplicate windows across partitions')


def variant_families(frame, prefix):
    return {tag.split(':',1)[1] for tag in frame.variant_group.astype(str)
            if tag.startswith(prefix+':')}


def check_variant_separation(parts):
    seen=set();held=set()
    for frame in parts.values():
        seen |= variant_families(frame,'train')
        held |= variant_families(frame,'holdout')
    if '' in seen or '' in held: raise ValueError('Empty variant family')
    overlap=seen & held
    if overlap: raise ValueError('Variant family appears as both train and holdout: '+str(sorted(overlap)))
    return seen


def eligible(frame,minimum_history,exclude_holdout):
    keep=frame.label.isin(['benign','attack']) & (frame.hist_sec>=minimum_history) & (frame.qa_n_http>0)
    held=frame.variant_group.str.startswith('holdout:')
    if exclude_holdout:
        pairs=set(frame.loc[held,'pair_id'])-{''}
        keep &= ~held & ~frame.pair_id.isin(pairs)
    out=frame[keep].copy()
    if out.empty or out.label.nunique()!=2: raise ValueError('Insufficient eligible classes; collect more development data')
    for pair,g in out[out.pair_id.ne('')].groupby('pair_id'):
        if set(g.label)!={'benign','attack'}: raise ValueError('Incomplete eligible matched pair: '+pair)
    out['y']=out.label.eq('attack').astype(int)
    return out.reset_index(drop=True),dict(input_windows=len(frame),eligible_windows=len(out),
        excluded_windows=int((~keep).sum()),heldout_windows_excluded=int((held & ~keep).sum()))


def fit(frame,columns,params,seed,shuffle=False):
    # Columns come only from constants, never user-supplied metadata lists.
    if columns not in data.RECIPES.values(): raise ValueError('Unregistered model recipe')
    y=frame.y.to_numpy().copy()
    if shuffle: y=np.random.default_rng(seed).permutation(y)
    model=XGBClassifier(**params,random_state=seed,n_jobs=2,eval_metric='aucpr',
                        scale_pos_weight=float((y==0).sum()/max(1,y.sum())))
    return model.fit(frame[columns].astype(float),y)


def threshold(negative_scores,fpr):
    scores=np.asarray(negative_scores,dtype=np.float64)
    if not len(scores) or not np.isfinite(scores).all(): raise ValueError('Need finite calibration negatives')
    # >= alert comparison: advance beyond tied boundary; retain float64 in scoring too.
    boundary=np.quantile(scores,1-fpr,method='higher')
    return float(np.nextafter(boundary,np.inf))


def metrics(frame,scores,cutoff,target_fpr):
    y=frame.y.to_numpy();scores=np.asarray(scores,dtype=np.float64)
    if len(y)!=len(scores) or not np.isfinite(scores).all(): raise ValueError('Invalid predictions')
    hit=scores>=cutoff;pos=y==1;neg=~pos
    r=dict(windows=len(y),positive_windows=int(pos.sum()),negative_windows=int(neg.sum()),
        base_rate=float(pos.mean()),threshold=float(cutoff),
        recall=float(hit[pos].mean()) if pos.any() else None,
        fpr=float(hit[neg].mean()) if neg.any() else None,
        precision=float(y[hit].mean()) if hit.any() else None,
        pr_auc=float(average_precision_score(y,scores)) if pos.any() and neg.any() else None)
    if pos.any() and neg.any():
        fp,tp,_=roc_curve(y,scores,drop_intermediate=False)
        r['recall_at_target_fpr_curve']=float(tp[fp<=target_fpr].max())
    else:r['recall_at_target_fpr_curve']=None
    # Alert-window counts are not alerts/hour: deduplication and exposure time are not established.
    r['alert_windows']=int(hit.sum())
    return r


def clusters(frame,seconds):
    """Temporal superblocks joined when a matched pair spans their boundary."""
    block=(frame.window_start.to_numpy(float)//seconds).astype(int)
    parent={int(b):int(b) for b in block}
    def root(b):
        while parent[b]!=b:
            parent[b]=parent[parent[b]];b=parent[b]
        return b
    for _,g in frame[frame.pair_id.ne('')].groupby('pair_id'):
        bs=set((g.window_start.to_numpy(float)//seconds).astype(int))
        first=root(int(next(iter(bs))))
        for b in bs:parent[root(int(b))]=first
    return np.array([root(int(b)) for b in block])


def difference_ci(frame,a,b,protocol):
    groups=clusters(frame,protocol['bootstrap_block_seconds']);units=np.unique(groups)
    if len(units)<4:
        return dict(CI95=None,clusters=len(units),reason='Too few temporal clusters; no significance claim')
    rows=[np.flatnonzero(groups==g) for g in units];y=frame.y.to_numpy()
    a,b=np.asarray(a),np.asarray(b);rng=np.random.default_rng(protocol['seed']);diff=[]
    for _ in range(protocol['bootstrap_repeats']):
        ix=np.concatenate([rows[j] for j in rng.integers(len(rows),size=len(rows))])
        if len(np.unique(y[ix]))<2:continue
        diff.append(float(average_precision_score(y[ix],a[ix])-average_precision_score(y[ix],b[ix])))
    reliable=len(diff)>=.9*protocol['bootstrap_repeats']
    return dict(CI95=list(map(float,np.quantile(diff,[.025,.975]))) if reliable else None,
        clusters=len(units),valid_repetitions=len(diff),reliable=reliable,
        limits='Paired temporal-block bootstrap; recurring actor/object dependence may remain. Not proof of independent episodes.')


def rule_scores(frame,name):
    if name=='rule_n_obj': return frame.n_obj.to_numpy(float)
    if name=='rule_n_obj_new': return frame.n_obj_new.to_numpy(float)
    if name=='rule_object_density': return (frame.n_obj/frame.n_req.clip(lower=1)).to_numpy(float)
    if name=='rule_pdp_deny': return frame.b_pdp_deny_rate.fillna(-1).to_numpy(float)
    raise ValueError('Unknown rule')


def predict(recipe,frame):
    if recipe['kind']=='rule': return rule_scores(frame,recipe['name'])
    return np.asarray(recipe['model'].predict_proba(frame[recipe['columns']].astype(float))[:,1],dtype=np.float64)


def evaluate(frame,recipes,protocol):
    scores={name:predict(recipe,frame) for name,recipe in recipes.items()}
    results={name:metrics(frame,scores[name],r['threshold'],protocol['target_fpr']) for name,r in recipes.items()}
    comparisons={}
    for left,right in [('A+B','A'),('A_strong+B','A_strong')]+[('A+B',r) for r in BASELINES]:
        comparisons[left+' minus '+right]=difference_ci(frame,scores[left],scores[right],protocol)
    hold=frame.variant_group.str.startswith('holdout:') & frame.y.eq(1)
    holdouts={name:dict(positive_windows=int(hold.sum()),
        recall=float((score[hold]>=recipes[name]['threshold']).mean()) if hold.any() else None)
        for name,score in scores.items()}
    return dict(metrics=results,PR_AUC_differences=comparisons,unseen_variants=holdouts,
                attack_episode_count=int(frame.loc[frame.y.eq(1),'run_id'].nunique()),
                matched_pairs=int(frame.loc[frame.pair_id.ne(''),'pair_id'].nunique()),
                actors=int(frame.entity.nunique()),independent_episode_count_verified=False),scores


def save_predictions(frame,scores,path):
    out=frame[['dataset','entity','window_start','window_end','label','run_id','pair_id','variant_group']].copy()
    for name,score in scores.items():out[name]=score
    out.to_csv(path,index=False)


def develop(protocol_file,out):
    out=Path(out)
    if out.exists(): raise ValueError('Preserve earlier experiment')
    protocol_file=Path(protocol_file);p=json.loads(protocol_file.read_text());validate_protocol(p)
    parts={};sources={};schemas=[]
    for name in ('fit','calibration','selection'):
        paths=[str((protocol_file.parent/Path(v)).resolve()) if not Path(v).is_absolute() else v for v in p['partitions'][name]]
        parts[name],hashes,ss=load_partition(paths);sources.update(hashes);schemas.extend(ss)
    truth_contract=label_contract(schemas)
    check_splits(parts,p['buffer_seconds'])
    seen_variants=check_variant_separation(parts)
    eligible_parts={};exclusions={}
    for name,frame in parts.items():eligible_parts[name],exclusions[name]=eligible(frame,p['minimum_history_seconds'],True)
    tr,ca,sel=[eligible_parts[k] for k in ('fit','calibration','selection')]
    recipes={}
    for name,columns in data.RECIPES.items():
        model=fit(tr,columns,p['xgboost_params'],p['seed'])
        r=dict(kind='xgboost',model=model,columns=list(columns))
        r['threshold']=threshold(predict(r,ca)[ca.y.eq(0)],p['target_fpr']);recipes[name]=r
    for name in BASELINES:
        recipes[name]=dict(kind='rule',name=name,
            threshold=threshold(rule_scores(ca,name)[ca.y.eq(0)],p['target_fpr']))
    report,predictions=evaluate(sel,recipes,p)
    negative=fit(tr,data.RECIPES['A_strong+B'],p['xgboost_params'],p['seed'],shuffle=True)
    negative_score=np.asarray(negative.predict_proba(sel[data.RECIPES['A_strong+B']].astype(float))[:,1],dtype=float)
    report['shuffled_fit_label_control']=dict(pr_auc=float(average_precision_score(sel.y,negative_score)),
        selection_base_rate=float(sel.y.mean()),note='One fixed-seed diagnostic; not guaranteed equal to base rate')
    # Report missingness separately; it is never added to primary recipes.
    diagnostic_names=['missingness_'+c for c in data.RECIPES['A_strong+B']]+COVERAGE
    def diagnostic_matrix(f):
        missing=f[data.RECIPES['A_strong+B']].isna().astype(float)
        missing.columns=diagnostic_names[:len(missing.columns)]
        return pd.concat([missing.reset_index(drop=True),f[COVERAGE].reset_index(drop=True)],axis=1).astype(float)
    diagnostic=XGBClassifier(**p['xgboost_params'],random_state=p['seed'],n_jobs=2,eval_metric='aucpr',
                             scale_pos_weight=float(tr.y.eq(0).sum()/tr.y.sum()))
    diagnostic.fit(diagnostic_matrix(tr),tr.y.to_numpy())
    dc=np.asarray(diagnostic.predict_proba(diagnostic_matrix(ca))[:,1],dtype=np.float64)
    ds=np.asarray(diagnostic.predict_proba(diagnostic_matrix(sel))[:,1],dtype=np.float64)
    report['coverage_missingness_only_control']=dict(
        metrics=metrics(sel,ds,threshold(dc[ca.y.eq(0)],p['target_fpr']),p['target_fpr']),
        columns=diagnostic_names,role='diagnostic_only_never_primary_model')
    report['missingness_audit']={c:{str(label):float(g[c].isna().mean()) for label,g in sel.groupby('label')}
                                for c in data.RECIPES['A_strong+B']}
    report['role']='development_only_not_independent_confirmation'
    report['runtime_versions']=runtime_versions()
    report['exclusions']=exclusions;report['all_recipes_reported']=True
    report['partition_sizes']={name:dict(windows=len(f),positive_windows=int(f.y.sum()),
        negative_windows=int(f.y.eq(0).sum())) for name,f in eligible_parts.items()}
    report['dataset_sources']=sources
    report['model_importance_gain']={name:dict(zip(r['columns'],map(float,r['model'].feature_importances_)))
        for name,r in recipes.items() if r['kind']=='xgboost'}
    report['deployment_ready']=False;report['availability_verified']=all(s['availability_verified'] for s in schemas)
    sample_indices=np.random.default_rng(p['seed']).choice(len(sel),size=min(len(sel),2000),replace=False)
    explanations={}
    for name,r in recipes.items():
        if r['kind']!='xgboost':continue
        contributions=r['model'].get_booster().predict(
            DMatrix(sel.iloc[sample_indices][r['columns']].astype(float)),pred_contribs=True)
        explanations[name]=dict(mean_absolute_tree_SHAP=dict(zip(r['columns'],map(float,
            np.abs(contributions[:,:-1]).mean(axis=0)))),windows=len(sample_indices),
            scale='raw model margin/log-odds; bias excluded',
            interpretation='Model explanation, not causal evidence or proof of independent feature value')
    report['explanations']=explanations

    bundle=dict(format='bola-experiment-bundle-v1',schema=data.semantic_schema(),recipes=recipes,protocol=p,
        label_contract=truth_contract,
        runtime_versions=runtime_versions(),
        implementation_sha256=implementation_hash(),created_at=time.time(),
        development_end=float(parts['selection'].window_end.max()),source_sha256=sources,
        development_pair_ids=sorted(set(pd.concat(parts.values()).pair_id)-{''}),
        development_seen_variants=sorted(seen_variants),
        deployment_ready=False)
    out.mkdir(parents=True)
    (out/'protocol.json').write_text(json.dumps(p,indent=2))
    joblib.dump(bundle,out/'bundle.joblib')
    (out/'bundle.sha256').write_text(ab.sha256(out/'bundle.joblib')+'\n')
    (out/'report.json').write_text(json.dumps(report,indent=2,allow_nan=False))
    save_predictions(sel,predictions,out/'selection-predictions.csv.gz')
    return report


def load_bundle(path):
    path=Path(path)
    if ab.sha256(path)!=(path.parent/'bundle.sha256').read_text().strip(): raise ValueError('Model bundle digest mismatch')
    bundle=joblib.load(path)
    if bundle['format']!='bola-experiment-bundle-v1' or bundle['schema']!=data.semantic_schema():
        raise ValueError('Model/feature schema mismatch')
    if bundle['implementation_sha256']!=implementation_hash(): raise ValueError('Scoring implementation changed')
    if bundle['runtime_versions']!=runtime_versions(): raise ValueError('Model runtime dependency versions changed')
    for name,recipe in bundle['recipes'].items():
        if recipe['kind']=='xgboost' and recipe['columns']!=data.RECIPES.get(name):
            raise ValueError('Model feature allowlist/order mismatch')
    return bundle


def score(bundle_file,dataset,out):
    """Batch shadow scorer: no labels/ground-truth needed to produce predictions."""
    out=Path(out)
    if out.exists(): raise ValueError('Preserve earlier scores')
    bundle=load_bundle(bundle_file);frame,schema=data.load(dataset)
    values={name:predict(r,frame) for name,r in bundle['recipes'].items()}
    table=frame[['entity','window_start','window_end']].copy()
    eligible=(frame.hist_sec >= bundle['protocol']['minimum_history_seconds'])
    for column in COVERAGE:
        eligible &= frame[column].ge(.95)
    eligible &= bool(schema.get('availability_verified',False))
    table['eligible_for_alert']=eligible
    for name,value in values.items():
        table[name]=value
        table[name+'_exceeds_threshold']=value>=bundle['recipes'][name]['threshold']
        table[name+'_alert']=eligible & table[name+'_exceeds_threshold']
    out.mkdir(parents=True);table.to_csv(out/'scores.csv.gz',index=False)
    (out/'audit.json').write_text(json.dumps(dict(role='batch_shadow_only',deployment_ready=False,
        availability_verified=schema['availability_verified'],model_sha256=ab.sha256(bundle_file),
        dataset_table_sha256=schema['table_sha256']),indent=2))
    return dict(rows=len(table),eligible_for_alert=int(eligible.sum()),deployment_ready=False)


def confirm(bundle_file,datasets,out):
    out=Path(out)
    if out.exists(): raise ValueError('Preserve earlier confirmation')
    bundle=load_bundle(bundle_file)
    frame,sources,schemas=load_partition(datasets);validate_rows(frame)
    if label_contract(schemas)!=bundle.get('label_contract','legacy-success-only'):
        raise ValueError('Confirmation ground truth differs from model development')
    if float(frame.window_start.min())<max(bundle['created_at'],bundle['development_end']+bundle['protocol']['buffer_seconds']):
        raise ValueError('Confirmation must be collected after model freeze and development buffer')
    if set(sources)&set(bundle['source_sha256']): raise ValueError('Confirmation reuses development dataset')
    if (set(frame.pair_id)-{''}) & set(bundle['development_pair_ids']):
        raise ValueError('Matched pair reused from development')
    check_variant_separation({'confirmation':frame})
    if variant_families(frame,'holdout') & set(bundle['development_seen_variants']):
        raise ValueError('Declared unseen variant was already used in development')
    selected,excluded=eligible(frame,bundle['protocol']['minimum_history_seconds'],False)
    report,values=evaluate(selected,bundle['recipes'],bundle['protocol'])
    report.update(role='frozen_model_confirmation',exclusions=excluded,
        model_sha256=ab.sha256(bundle_file),input_sha256=sources,thresholds_refit=False,
        deployment_ready=False,proposal_acceptance_established=False,confirmation_sampling_preregistered=False,
        outstanding=['prospective collection/sampling protocol freeze verification']+['independent attack units and >=150h valid representative background verification',
                     'arrival-time deadline validation','shadow operational validation'])
    out.mkdir(parents=True);(out/'report.json').write_text(json.dumps(report,indent=2,allow_nan=False))
    save_predictions(selected,values,out/'confirmation-predictions.csv.gz')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('develop');p.add_argument('--protocol',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    p=sub.add_parser('confirm');p.add_argument('--bundle',type=Path,required=True);p.add_argument('--datasets',nargs='+',required=True);p.add_argument('--out',type=Path,required=True)
    p=sub.add_parser('score');p.add_argument('--bundle',type=Path,required=True);p.add_argument('--dataset',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    args=parser.parse_args()
    if args.command=='develop': result=develop(args.protocol,args.out)
    elif args.command=='confirm': result=confirm(args.bundle,args.datasets,args.out)
    else: result=score(args.bundle,args.dataset,args.out)
    print(json.dumps(result,indent=2,allow_nan=False))
