"""Read-only diagnosis of source dependence in user attribution, one old dev chunk."""
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,'ml')
import ab_features as ab
import features_v2 as fv

raw=Path('results/final/chunks/c0021-20261106T084456')
cache=Path('results/ab-development-20261114/events/c0021-20261106T084456.jsonl.gz')
sid_map=fv.gate.build_sid_map([str(raw)])
users,ambiguous=ab.identity_map(raw,sid_map)
bff={};conflicts=set();events=Counter()
with fv.gate._open_any(str(raw/'bff.jsonl.gz')) as file:
    for line in file:
        body=fv.gate._body(json.loads(line));events[body.get('event','unknown')]+=1
        rid=body.get('request_id')
        user=body.get('username') or sid_map.get(body.get('sid',''))
        if rid and user:
            if rid in bff and bff[rid]!=user:conflicts.add(rid)
            bff[rid]=user
bff={k:v for k,v in bff.items() if k not in conflicts}
ids={e['req_id'] for e in ab.read_cache(cache) if e['stream']=='envoy' and e['req_id']}
http_id_fields=Counter();raw_envoy=0
with fv.gate._open_any(str(raw/'envoy.jsonl.gz')) as file:
    for line in file:
        body=fv.gate._body(json.loads(line));raw_envoy+=1
        for key in ('user','username','subject','sub','authorization','cookie','headers'):
            if body.get(key):http_id_fields[key]+=1
covered=ids&bff.keys()
r=dict(role='one_historical_development_chunk_source_dependency_diagnostic',
    chunk=raw.name,canonical_user_HTTP_request_ids=len(ids),
    with_OPA_derived_identity=sum(i in users for i in ids),
    with_BFF_audit_only_identity=len(covered),
    BFF_audit_only_fraction=len(covered)/len(ids),
    BFF_OPA_agreement_on_overlap=sum(bff[i]==users.get(i) for i in covered),
    ambiguous_OPA_ids=len(ambiguous),ambiguous_BFF_ids=len(conflicts),
    raw_envoy_lines=raw_envoy,raw_envoy_explicit_user_fields=dict(http_id_fields),BFF_event_counts=dict(events),
    interpretation='Current A features use Envoy values but their user grouping uses OPA/BFF identity resolution. The feature ablation conditions on this shared attribution and does not measure the total value of Zero Trust observability.',
    limits='Conditioned on requests assigned user by current OPA-based resolver; not all HTTP traffic, not a causal no-Zero-Trust deployment comparison. A conventional HTTP gateway can log user/session/request mapping; its absence here is a logging limitation, not proof HTTP cannot do so.',
    input_sha256={str(p):ab.sha256(p) for p in [cache,raw/'bff.jsonl.gz',raw/'opa.jsonl.gz',raw/'envoy.jsonl.gz',Path(__file__)]})
Path('results/proposal-directions-20261115/identity-dependency.json').write_text(json.dumps(r,indent=2))
print(json.dumps({k:v for k,v in r.items() if k!='input_sha256'},indent=2))
