"""Deterministic reasoning checks; synthetic, no traffic or model performance claim."""
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'ml'))
import pandas as pd
import ab_features as ab
import b_observability_gate as gate


def entropy(values):
    counts=Counter(values);n=len(values)
    return -sum(v/n*math.log2(v/n) for v in counts.values())


def conditional_entropy(target,contexts):
    groups={}
    for y,c in zip(target,contexts):groups.setdefault(c,[]).append(y)
    return sum(len(v)/len(target)*entropy(v) for v in groups.values())


def main():
    # Same A and B marginals in each class; their relationship carries all label information.
    rows=[];plan=[]
    for label in ['benign','attack']:
        eid='illustration:'+label
        plan.append(dict(episode_id=eid,pair_id='illustration',label=label,familiarity='known',pattern='example'))
        for a in [0,1]:
            b=a if label=='benign' else 1-a
            row={c:0. for c in ab.A_COLS+ab.B_CORE}
            row.update(n_req=1+a,b_n_dst=1+b,run_id=eid,label=label,hist_sec=2000)
            rows.append(row)
    result=gate.audit(pd.DataFrame(rows),plan)
    y=[int(r['label']=='attack') for r in rows]
    aa=[r['n_req'] for r in rows];bb=[r['b_n_dst'] for r in rows]
    h_a=conditional_entropy(y,aa);h_ab=conditional_entropy(y,list(zip(aa,bb)))
    assert result['status']=='NO_PAIRED_B_SEPARATION_OBSERVED'
    assert h_a==1. and h_ab==0.
    assert all(int(a!=b)==yy for a,b,yy in zip(aa,bb,y))
    src='spiffe://ztlab.local/aws/bff';dst='spiffe://ztlab.local/openstack/crapi-identity'
    acl=(ROOT/'opa/crapi-policies/service_acl.rego').read_text()
    assert src in acl and dst in acl
    paths=['/identity/api/v2/vehicle/own-id/location','/identity/api/v2/vehicle/foreign-id/location']
    # Illustrates the exact prefix used in the source ACL, not an OPA runtime evaluation.
    prefix='/identity/api'
    assert all(path.startswith(prefix) for path in paths)
    output=dict(role='synthetic_reasoning_and_static_source_checks_not_live_or_model_results',
        interaction_counterexample=dict(rows=rows,gate_status=result['status'],
            H_label_given_A_bits=h_a,H_label_given_A_B_bits=h_ab,
            conditional_information_bits=h_a-h_ab,
            conclusion='Equal paired B marginals cannot exclude conditional predictive value or interactions. Gate itself disclaims global independence; do not use its status to reject the thesis hypothesis.'),
        static_policy_example=dict(source=src,destination=dst,method='GET',prefix=prefix,paths=paths,
            conclusion='The source ACL accepts the same path prefix for both IDs. No live policy equivalence or end-to-end authorization decision is asserted.'),
        base_rate_illustration=[dict(prevalence=p,recall=.8,FPR=.01,precision=.8*p/(.8*p+.01*(1-p))) for p in [.5,.01,.001]],
        zero_error_FPR_bound=dict(independent_negative_units=299,one_sided_95_upper=1-.05**(1/299),
            warning='IID binomial illustration only; overlapping windows are dependent and cannot be counted as 299 independent trials.'),
        hashes={f:hashlib.sha256((ROOT/f).read_bytes()).hexdigest() for f in ['ml/b_observability_gate.py','opa/crapi-policies/service_acl.rego',str(Path(__file__).relative_to(ROOT))]})
    out=Path(__file__).with_name('reasoning-checks.json')
    if out.exists():raise FileExistsError('Preserve earlier result')
    out.write_text(json.dumps(output,indent=2))
    print(json.dumps({k:v for k,v in output.items() if k not in ['interaction_counterexample','hashes']},indent=2))
    print('interaction: gate reports no paired B separation, but H(Y|A)=1 and H(Y|A,B)=0 bit')

if __name__=='__main__':main()
