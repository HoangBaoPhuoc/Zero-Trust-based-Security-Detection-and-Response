"""Read-only exploratory audit. Never reads fresh confirmation events or trains models."""
import sys,json,math,hashlib
from pathlib import Path
from collections import defaultdict,Counter
import pandas as pd
sys.path.insert(0,str(Path('ml').resolve()))
import ab_features as ab
from b_direction_features import requests,INTERACTION_B
root=Path('results/research-options-20261115')
cache=Path('results/ab-development-20261114/events/c0021-20261106T084456.jsonl.gz')
by=defaultdict(list)
for e in ab.read_cache(cache): by[e['entity']].append(e)
traces=[]
for entity,events in by.items():
 ts,_=requests(events)
 for t in ts: t['entity']=entity
 traces.extend(ts)
del by
traces.sort(key=lambda t:t['ts'])
valid=[t for t in traces if t['graph']]
cut=int(.7*len(valid)); fit,test=valid[:cut],valid[cut:]
models={}
for mode in ['route','user_route']:
 counts=defaultdict(Counter)
 key=lambda t: t['route'] if mode=='route' else (t['entity'],t['route'])
 for t in fit:counts[key(t)][t['graph']]+=1
 pred={k:c.most_common(1)[0][0] for k,c in counts.items()}
 known=[t for t in test if key(t) in pred]
 objs=[t for t in known if t['http_objects']]
 def accuracy(rows):return sum(pred[key(t)]==t['graph'] for t in rows)/len(rows) if rows else None
 models[mode]={'fit_requests':len(fit),'test_requests':len(test),'known_context_test':len(known),'test_coverage':len(known)/len(test),'exact_graph_accuracy_on_known_context':accuracy(known),'object_requests_on_known_context':len(objs),'exact_graph_accuracy_object_requests':accuracy(objs)}
route_counts=defaultdict(Counter)
for t in valid:route_counts[t['route']][t['graph']]+=1
entropy=sum(sum(c.values())*-sum((n/sum(c.values()))*math.log2(n/sum(c.values())) for n in c.values()) for c in route_counts.values())/len(valid)
comparison=json.loads(Path('results/b-directions-20261114/evaluation/comparison.json').read_text())
frame=pd.read_csv('results/b-directions-20261114/http-controls/features.csv.gz')
frame['y']=((frame.label=='attack')&(frame.scenario=='bola')).astype(int)
keep=(frame.entity.isin(comparison['cohort'])&(frame.hist_sec>=1800)&(frame.qa_n_http>0)&(frame.label!='attack_idle')&~((frame.label=='attack')&(frame.scenario!='bola')))
keep &= (frame.y==0)|frame.variant_group.fillna('').str.startswith('train:')
selection=frame[keep & frame.chunk_id.str[:5].isin(comparison['parent_protocol']['selection_chunks'])]
missing={}
for c in INTERACTION_B:
 missing[c]={str(y):{'windows':len(d),'missing_fraction':float(d[c].isna().mean()),'unique_observed_values':int(d[c].nunique())} for y,d in selection.groupby('y')}
from sklearn.metrics import average_precision_score
missing_only={}
for col in ['ib_new_object_route_rate','hc_identity_object_fraction']:
 score=selection[col].notna().astype(int)
 missing_only[col]={'pr_auc':float(average_precision_score(selection.y,score)),'note':'binary presence only, no model fit; exploratory; HTTP present is not a full value-matched control'}
result={'missingness_only_diagnostic':missing_only,'role':'exploratory_observability_audit_not_confirmation','scope':'one historical development chunk for graphs; existing selection for missingness; no fresh confirmation read','graph_chunk':str(cache),'graph_requests':len(traces),'with_graph':len(valid),'graph_signatures':len({t['graph'] for t in valid}),'normalized_routes':len(route_counts),'within_chunk_graph_majority_temporal_prediction':models,'empirical_conditional_entropy_graph_given_route_bits':entropy,'caveat':'A high prediction accuracy implies route confounding is plausible, not proof of conditional independence or zero information about BOLA. Same-chunk temporal test is diagnostic only.','selection_windows':len(selection),'selection_positive_windows':int(selection.y.sum()),'B_missingness_by_label':missing,'input_sha256':{str(p):ab.sha256(p) for p in [cache,Path('results/b-directions-20261114/http-controls/features.csv.gz'),Path(__file__)]}}
(root/'observability-audit.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result,indent=2))
