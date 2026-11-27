import json
from pathlib import Path
import sys
import unittest
import tempfile
from unittest.mock import patch
from collections import Counter

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'ml')]
import pandas as pd
import matched_bola_v3 as v3
import ab_features as ab
from authorization_evidence_v3 import CausalObserver,aggregate
from b_observability_gate import audit


def evidence(**updates):
    row=dict(source='application_owner_endpoint',publisher_principal='spiffe://ztlab.local/openstack/crapi-identity',
        resource_type='vehicle',resource_id='one',observed_at=10,available_at=11,valid_until=30,
        grants=[dict(user='owner',actions=['read'])],evidence_sha256='a'*64,complete_policy=False)
    return dict(row,**updates)


class ResearchTests(unittest.TestCase):
    def protocol(self):return json.loads((ROOT/'docs/MATCHED-BOLA-V3-2026-11-15.json').read_text())
    def test_pace_and_familiarity_are_counterbalanced(self):
        plan=v3.make_plan(self.protocol())
        self.assertEqual(len(plan),24)
        cells=Counter((e['familiarity'],e['pattern'],e['label']) for e in plan)
        for pace in ['burst','slow']:
            for label in ['benign','attack']:
                self.assertEqual(cells['first_direct_read',pace,label],2)
                self.assertEqual(cells['previously_read',pace,label],4)
        for actor in self.protocol()['actors']:
            seq=[e for e in plan if e['actor']==actor]
            self.assertEqual([e['familiarity'] for e in seq[:2]],['first_direct_read']*2)
            self.assertTrue(all(e['familiarity']=='previously_read' for e in seq[2:]))
        self.assertEqual(plan,v3.make_plan(self.protocol()))
    def test_each_pair_keeps_HTTP_budget_and_ownership_contract(self):
        pairs={}
        for e in v3.make_plan(self.protocol()):pairs.setdefault(e['pair_id'],[]).append(e)
        for arms in pairs.values():
            self.assertEqual({e['label'] for e in arms},{'benign','attack'})
            for key in ['actor','pattern','familiarity','request_count','distinct_objects','expected_new_objects','intervals']:
                self.assertEqual(arms[0][key],arms[1][key])
    def test_delayed_evidence_cannot_leak_backwards(self):
        observer=CausalObserver([evidence(available_at=20)])
        self.assertEqual(observer.check('owner','vehicle','one','read',12)['decision'],'UNKNOWN')
        self.assertEqual(observer.check('owner','vehicle','one','read',21)['decision'],'ALLOW')
    def test_nonownership_does_not_prove_denial(self):
        observer=CausalObserver([evidence()])
        self.assertEqual(observer.check('other','vehicle','one','read',12)['decision'],'UNKNOWN')
    def test_full_revocation_overrides_partial_owner_snapshot(self):
        complete=evidence(source='application_authorization_service',
            publisher_principal='spiffe://ztlab.local/aws/authorization-service',
            complete_policy=True,policy_version='v2',complete_actions=['read'],grants=[],observed_at=12,available_at=12)
        observer=CausalObserver([complete,evidence(observed_at=13,available_at=13)])
        self.assertEqual(observer.check('owner','vehicle','one','read',14)['decision'],'DENY')
        self.assertEqual(observer.check('owner','vehicle','one','write',14)['decision'],'UNKNOWN')
    def test_label_ledger_and_forged_publishers_are_rejected(self):
        for row in [evidence(label='attack'),evidence(source='attack_runner'),evidence(publisher_principal='caller')]:
            with self.assertRaises(ValueError):CausalObserver([row])
    def test_unknown_coverage_cannot_become_zero_deny_feature(self):
        q=dict(user='other',resource_type='vehicle',resource_id='one',action='read',timestamp=12)
        r=aggregate(CausalObserver([evidence()]),[q])
        self.assertIsNone(r['features']['be_deny_rate'])
        self.assertFalse(r['ready_for_feature_evaluation'])
        with self.assertRaises(ValueError):aggregate(CausalObserver([]),[dict(q,verified_label='attack')])
    def frame_plan(self,different=False,missing=False):
        plan=v3.make_plan(self.protocol())
        rows=[]
        for e in plan:
            if missing and e is plan[-1]:continue
            r={c:1 for c in ab.A_COLS+ab.B_CORE}
            if different:r['b_xcloud_ratio']=1 if e['label']=='attack' else 0
            r.update(run_id=e['episode_id'],label=e['label'],hist_sec=2000)
            rows.append(r)
        return pd.DataFrame(rows),plan
    def test_no_B_separation_does_not_claim_advantage(self):
        frame,plan=self.frame_plan();r=audit(frame,plan)
        self.assertEqual(r['status'],'NO_PAIRED_B_SEPARATION_OBSERVED')
        self.assertFalse(r['proof_AB_exceeds_A']);self.assertFalse(r['long_confirmation_ready'])
    def test_B_variation_is_not_proof_of_gain(self):
        frame,plan=self.frame_plan(different=True);r=audit(frame,plan)
        self.assertEqual(r['status'],'B_VARIATION_REQUIRES_HTTP_CONTROL')
        self.assertFalse(r['proof_AB_exceeds_A'])
    def test_missing_pair_blocks_signal_audit(self):
        frame,plan=self.frame_plan(missing=True)
        self.assertEqual(audit(frame,plan)['status'],'BLOCKED_DATA_QUALITY')

    def test_v3_full_execution_preserves_freshness_and_balanced_arms(self):
        class Clock:
            t=10000
            def now(self):return self.t
            def sleep(self,s):self.t+=s
        clock=Clock()
        class FakeClient:
            def __init__(self,config,out):self.out=out;self.seq=0;self.last_seen={}
            def record(self,r):
                with (self.out/'requests.jsonl').open('a') as f:f.write(json.dumps(r)+'\n')
            def request(self,user,method,path,payload=None,phase='setup',**meta):
                self.seq+=1;clock.t+=.1
                self.last_seen[user]=clock.now()
                row=dict(sequence=self.seq,request_id=str(self.seq),entity=user,method=method,path=path,
                    start=clock.now(),end=clock.now()+.01,http_code=200,phase=phase,response_sha256='a'*64,**meta)
                if path.endswith('/vehicles'):body=[dict(uuid=user+'-id',vin=user+'-vin')]
                elif path.endswith('/dashboard'):body={}
                elif '/community/' in path:body={'posts':[dict(id='post-1')]}
                else:
                    owner=path.split('/vehicle/')[1].split('/')[0].removesuffix('-id')
                    body={'email':owner+'@ztlab.local'}
                return 200,body,row
        protocol=self.protocol();protocol['warmup_seconds']=0;protocol['minimum_history_seconds']=0
        with tempfile.TemporaryDirectory() as tmp,patch.object(v3.base,'Client',FakeClient), \
             patch.object(v3.base,'verify_trace_probe'),patch.object(v3.base.time,'time',clock.now), \
             patch.object(v3.base.time,'monotonic',clock.now),patch.object(v3.base.time,'sleep',clock.sleep):
            result=v3.run(protocol,{},Path(tmp)/'out')
            self.assertTrue(result['quality']['passed'])
            self.assertEqual(result['quality']['measured_requests'],96)
            rows=[json.loads(line) for line in (Path(tmp)/'out/requests.jsonl').read_text().splitlines()]
            self.assertEqual(sum(r.get('object_first_direct_read',False) for r in rows),8)
            for counts in result['quality']['per_actor'].values():
                self.assertEqual(counts,{'benign':12,'attack':12})

    def test_equal_medians_do_not_hide_distributional_B_signal(self):
        frame,plan=self.frame_plan()
        first=frame.copy();second=frame.copy()
        first.loc[first.label=='attack','b_n_dst']=0
        second.loc[second.label=='attack','b_n_dst']=2
        r=audit(pd.concat([first,second],ignore_index=True),plan)
        self.assertEqual(r['status'],'B_VARIATION_REQUIRES_HTTP_CONTROL')
        self.assertEqual(r['pairs_with_B_distribution_difference'],12)

if __name__=='__main__':unittest.main()
