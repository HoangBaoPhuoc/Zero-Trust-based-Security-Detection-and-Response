"""Offline counterexamples for acceptance tools. No traffic, no source changes."""
from pathlib import Path
import json,sys,tempfile
from datetime import datetime,timezone
from unittest.mock import patch
import numpy as np
import pandas as pd
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'ml')]
import audit_thesis_dataset as volume
import bola_experiment as experiment
import score
OUT=Path(__file__).resolve().parent
results={}
def epoch(t):return datetime.fromtimestamp(t,timezone.utc).isoformat()
with tempfile.TemporaryDirectory() as tmp:
 p=Path(tmp);rows=[dict(chunk_id='one',status='valid',t_start=0,t_end=540000)]
 rows += [dict(**{'class':'attack'},run_id=str(i),status='attack',scenario='bfla',target_entity='a',variant_group='train:x',t_start=epoch(1),t_end=epoch(2)) for i in range(100)]
 runs=p/'runs.jsonl';runs.write_text(''.join(json.dumps(r)+'\n' for r in rows));a=volume.audit(runs,p)
 results['volume_counts_non_BOLA']=dict(volume_pass=a['volume_criteria_pass'],BOLA_count=a['by_family'].get('bola',0),total_attacks=a['independent_attacks'],interpretation='Volume gate accepts 100 BFLA with zero BOLA; not a valid BOLA count gate.')
 rows=[dict(chunk_id=c,status='valid',t_start=0,t_end=270000) for c in ['one','two']]+[dict(**{'class':'attack'},run_id=str(i),status='attack',scenario='bola',target_entity='a',variant_group='train:x',t_start=epoch(1),t_end=epoch(2)) for i in range(100)]
 runs.write_text(''.join(json.dumps(r)+'\n' for r in rows));a=volume.audit(runs,p)
 results['volume_double_counts_overlapping_time']=dict(reported_hours=a['hours'],union_hours=75,volume_pass=a['volume_criteria_pass'],interpretation='Overlapping valid chunks are summed; QA background exposure is not verified.')
# A nonnegative per-request overhead example disproves the claimed quantile upper bound.
base=np.zeros(10000);base[:200]=100
overhead=np.zeros(10000);overhead[200:400]=100
full=base+overhead
results['difference_of_p99_is_not_p99_overhead']=dict(p99_full_minus_p99_base=float(np.quantile(full,.99)-np.quantile(base,.99)),p99_true_overhead=float(np.quantile(overhead,.99)),interpretation='Mathematical counterexample only; does not estimate true overhead of this deployment.')
# Control the row source without contacting Loki; a repeated closed window is emitted each time.
from types import SimpleNamespace
bundle=dict(model=SimpleNamespace(predict_proba=lambda x:np.tile([.1,.9],(len(x),1))),feature_cols=['n_req'],threshold=.5,scope='same-user',warmup_sec=1800)
frame=pd.DataFrame([dict(entity='victim01',entity_type='user',n_req=1,hist_sec=7200,window_start=300.,window_end=600.)])
with tempfile.TemporaryDirectory() as tmp:
 args=SimpleNamespace(loki='unused',window=300,step=60,out=tmp,threshold=None,post=False,incident_url='unused')
 with patch.object(score,'featurize_recent',return_value=frame.copy()):
  score.run_once(args,bundle);score.run_once(args,bundle)
 logged=[json.loads(l) for l in (Path(tmp)/'shadow_scores.jsonl').read_text().splitlines()]
 results['legacy_shadow_duplicate_emission']=dict(rows=len(logged),unique_entity_windows=len({(r['entity'],r['window_end']) for r in logged}),interpretation='run_once has no emitted-window dedup; repeats count as separate log rows. New online scorer must define idempotent window IDs.')
# Fixed positive/negative population; the reported curve oracle differs from the locked threshold.
f=pd.DataFrame({'y':[0,0,1,1]})
r=experiment.metrics(f,np.array([.1,.2,.3,.4]),.9,.01)
results['locked_threshold_vs_curve_oracle']=dict(recall_locked=r['recall'],fpr_locked=r['fpr'],curve_oracle=r['recall_at_target_fpr_curve'],interpretation='Current evaluator correctly reports separately; acceptance must use locked threshold plus curve metric, never substitute curve oracle for deployed performance.')
(OUT/'counterexamples.json').write_text(json.dumps(results,indent=2))
print(json.dumps(results,indent=2))
