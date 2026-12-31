"""Offline counterexamples only; no app/policy/dataset modifications or network calls."""
import json
from pathlib import Path
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'ml'),str(ROOT/'tests')]
import confirmation_plan as freeze
import confirmation_executor as ex
from test_confirmation_executor import make_plan,Clock,good,START,MIX
OUT=Path(__file__).resolve().parent

def save(name,result):
    (OUT/name).write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp);model=root/'model';model.write_text('synthetic model')
    plan=make_plan();last=dict(plan['attack_units'][-1])
    for i in range(100,110):
        plan['attack_units'].append(dict(last,unit_id=str(i),pair_id='p'+str(i),start=START+i*8000,end=START+i*8000+60))
    freeze.freeze(plan,model,[],root/'freeze',now=START-1)
    clock=Clock(START-5)
    runner=ex.Executor(root/'freeze',root/'run',clock=clock,sleep=clock.sleep)
    runner.run(lambda unit:good(unit,clock))
    rows=ex.Ledger(root/'run'/ex.LEDGER).records()
    stop=next(i for i,r in enumerate(rows) if r.get('event')=='unit' and r.get('unit_id')=='99')
    prefix=rows[:stop+1]
    truncated=root/'truncated-ledger.jsonl'
    truncated.write_text(''.join(json.dumps(r)+'\n' for r in prefix))
    chunks=root/'chunks.jsonl'
    chunks.write_text(json.dumps(dict(chunk_id='synthetic',status='valid',t_start=START,t_end=START+540000,scenario_mix=MIX))+'\n')
    result=ex.accept(root/'freeze',truncated,chunks,root/'acceptance')
    save('executor-truncation-counterexample.json',dict(test='scheduled units omitted without terminal statuses or end event',
        planned=110,verified=result['verified_units'],not_run=result['not_run_units'],accepted=result['passed'],
        end_event_present=any(r.get('event')=='end' for r in prefix)))

available=[10020.1,10200.1];ends=[int((a-30)//60)*60 for a in available]
save('shadow-window-skip-counterexample.json',dict(observation_times=available,selected_window_ends=ends,
    skipped_window_ends=list(range(ends[0]+60,ends[1],60)),cause='Only latest window end is scored; no pending-grid cursor'))

import object_authz_features as oaf
save('authz-principal-counterexample.json',dict(test='parked extension trusts any SPIFFE URI ending in /bff',
    accepted={s:bool(oaf.trusted_hop(s)) for s in ['spiffe://ztlab.local/aws/bff','spiffe://untrusted.example/other/bff']},
    scope='offline extractor only; not evidence of a live mesh bypass'))

from test_object_authz_experiment import frame,PROTOCOL
import object_authz_experiment as oa
rows=frame(0,1.,1)
report=oa.evaluate(rows,rows,rows,dict(PROTOCOL,bootstrap_repeats=100))
save('authz-partition-reuse-counterexample.json',dict(test='same synthetic rows used for fit/calibration/test',
    accepted=True,rows_per_partition=len(rows),role=report['role'],
    scope='parked experimental evaluator; not the main bola_experiment pipeline'))
