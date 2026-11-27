#!/usr/bin/env python3
"""Optional B extension using causally available authorization evidence.

Not original proposal B and not a live authorization exporter. Publisher trust
must be established by authenticated ingestion; a principal string in JSON is
not proof of authenticity. Pilot owner/attack ledgers are not accepted sources.
"""
import argparse
import json
from pathlib import Path

from entitlement_observer import validate

PUBLISHERS={
    'application_authorization_service':{'spiffe://ztlab.local/aws/authorization-service'},
    'application_owner_endpoint':{'spiffe://ztlab.local/openstack/crapi-identity'},
    'application_authenticated_creation':{'spiffe://ztlab.local/aws/crapi-workshop'},
}
FORBIDDEN={'label','verified_label','expected_label','expected_decision','victims_used','pair_id','episode_id','phase'}


class CausalObserver:
    def __init__(self,records):
        self.records=[]
        for item in records:
            if FORBIDDEN&item.keys():raise ValueError('Ground truth/fixture metadata is not authorization evidence')
            record=validate(dict(item))
            if record.get('publisher_principal') not in PUBLISHERS[record['source']]:
                raise ValueError('Publisher not registered for this evidence source')
            if 'available_at' not in record or not record['observed_at']<=record['available_at']:
                raise ValueError('Need causal availability timestamp after observation')
            self.records.append(record)

    def check(self,user,resource_type,resource_id,action,timestamp):
        available=[r for r in self.records if r['resource_type']==resource_type
            and str(r['resource_id'])==str(resource_id)
            and r['observed_at']<=timestamp<r['valid_until'] and r['available_at']<=timestamp]
        complete=[r for r in available if r.get('complete_policy') and action in r.get('complete_actions',[])]
        # A live complete authority decision cannot be overridden by newer partial ownership evidence.
        candidates=complete or available
        if not candidates:return {'decision':'UNKNOWN','reason':'no_current_causally_available_authority'}
        latest=max(r['observed_at'] for r in candidates)
        newest=[r for r in candidates if r['observed_at']==latest]
        if len({json.dumps(r,sort_keys=True) for r in newest})!=1:
            return {'decision':'UNKNOWN','reason':'conflicting_evidence'}
        r=newest[0]
        grant=any(g['user']==user and action in g['actions'] for g in r['grants'])
        decision='ALLOW' if grant else 'DENY' if complete else 'UNKNOWN'
        return dict(decision=decision,reason='complete_authority' if complete else 'partial_positive_grant_only',
                    policy_version=r.get('policy_version'),evidence_sha256=r['evidence_sha256'])


def aggregate(observer,queries):
    decisions=[]
    for q in queries:
        if FORBIDDEN&q.keys():raise ValueError('Queries must come from observed requests, not label ledger')
        decisions.append(observer.check(q['user'],q['resource_type'],q['resource_id'],q['action'],q['timestamp']))
    known=sum(d['decision']!='UNKNOWN' for d in decisions)
    complete=bool(decisions) and known==len(decisions)
    deny=sum(d['decision']=='DENY' for d in decisions)
    return dict(role='optional_authorization_context_extension_not_original_B',
        decisions=decisions,qa_known_fraction=known/len(decisions) if decisions else 0,
        features={'be_deny_rate':deny/len(decisions) if complete else None},
        rule_only_baseline_score=deny/len(decisions) if complete else None,
        ready_for_feature_evaluation=complete,
        no_ML_gain_claim=True,
        note='Unknown evidence is not permission denial. This feature equals an explicit rule signal; ML must be compared with that rule and A+same-context control.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--evidence',type=Path)
    p.add_argument('--queries',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    args=p.parse_args()
    if args.out.exists():p.error('Preserve previous audit')
    records=[json.loads(x) for x in args.evidence.read_text().splitlines() if x.strip()] if args.evidence else []
    queries=[json.loads(x) for x in args.queries.read_text().splitlines() if x.strip()]
    result=aggregate(CausalObserver(records),queries)
    result['authenticated_producer_connected']=False
    result['deployment_ready']=False
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2))
