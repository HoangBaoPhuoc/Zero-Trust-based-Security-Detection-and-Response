"""Deterministic code counterexamples, not model-performance measurements."""
import json
from pathlib import Path
import sys
sys.path.insert(0,'ml')
import features_v2 as old
import ab_features as separated
from matched_features_v2 import object_ids as repaired_object_ids

def event(ts,stream,rid,code=None,decision=None):
    return dict(ts=ts,stream=stream,entity='u',entity_type='user',req_id=rid,
        src='spiffe://ztlab.local/aws/bff',dst='spiffe://ztlab.local/openstack/crapi-identity',
        method='GET',path='/identity/api/v2/vehicle/11111111-1111-1111-1111-111111111111/location',
        code=code,decision=decision,bytes=100 if stream=='envoy' else None,
        rt=4 if stream=='envoy' else None,posture=None,acr='',objs={'uuid:one'})
http=[event(1000,'envoy','r1','403'),event(1010,'envoy','r2','200')]
extra=[event(1000.01,'opa','r1',decision=False),event(1000.02,'bff','r1','403',False)]
a=old.window_features(http,900,{'uuid:one':0},{})
b=old.window_features(http+extra,900,{'uuid:one':0},{})
timeline=separated.Timeline('u',http+extra,separated.History())
c=separated.window_features(timeline,timeline.window(900,1200),900,1200)
p='/community/api/v2/community/posts/AbCdEfGhIjKlMnOpQrStUv'
result=dict(role='synthetic_counterexamples_proving_code_semantics_not_real_detection_gain',
 legacy_A_changes_with_same_HTTP={k:dict(HTTP_only=a[k],with_OPA_BFF=b[k]) for k in old.FEATURES_A if a[k]!=b[k]},
 one_PDP_denial=dict(legacy_deny_count=b['deny_count'],legacy_deny_rate=b['deny_rate'],
     separated_PDP_count=c['b_pdp_deny_count'],separated_PDP_rate=c['b_pdp_deny_rate']),
 same_HTTP_corrected=dict(pct_4xx=c['pct_4xx'],gap_mean=c['gap_mean'],n_req=c['n_req']),
 public_object_count=dict(legacy=len(old.object_ids(p)),corrected=len(repaired_object_ids(p))),
 source_sha256={str(f):separated.sha256(f) for f in [Path(__file__),Path('ml/features_v2.py'),Path('ml/ab_features.py'),Path('ml/matched_features_v2.py')]})
assert result['legacy_A_changes_with_same_HTTP']
assert b['deny_count']==3 and c['b_pdp_deny_count']==1
assert len(old.object_ids(p))==0 and len(repaired_object_ids(p))==1
Path('results/proposal-code-audit-20261115/counterexamples.json').write_text(json.dumps(result,indent=2))
print(json.dumps({k:v for k,v in result.items() if k!='source_sha256'},indent=2))
