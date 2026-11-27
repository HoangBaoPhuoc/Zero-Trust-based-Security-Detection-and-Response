import gzip
import json
import math
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'ml'),str(ROOT/'tests')]
import ab_features as ab
import feature_contract as contract
import features as entry
import collection_quality as quality
import matched_bola_v3 as pilot


def event(ts,stream='envoy',rid='r',code='200',decision=None,path='/vehicles/123'):
    return dict(ts=ts,stream=stream,entity='u',entity_type='user',req_id=rid,
        src='spiffe://ztlab.local/aws/bff',dst='spiffe://ztlab.local/openstack/identity',
        method='GET',path=path,code=code,decision=decision,bytes=100 if stream=='envoy' else None,
        rt=4 if stream=='envoy' else None,posture=None,acr='',objs=contract.object_ids(path))


def window(events):
    timeline=ab.Timeline('u',events,ab.History())
    return contract.window_features(timeline,timeline.window(900,1200),900,1200)


class ContractTests(unittest.TestCase):
    def test_nonHTTP_logs_cannot_change_A(self):
        http=[event(1000,code='403'),event(1010,rid='s')]
        a=window(http)
        b=window(http+[event(1000.01,'opa',code=None,decision=False),event(1000.02,'bff',code='403',decision=False)])
        self.assertEqual({c:a[c] for c in contract.A_COLS},{c:b[c] for c in contract.A_COLS})
        self.assertEqual(b['pct_4xx'],.5);self.assertEqual(b['gap_mean'],10)
    def test_one_denial_is_one_PDP_hop_not_three_log_lines(self):
        r=window([event(1000,code='403'),event(1001,'opa',code=None,decision=False),
                  event(1002,'bff',code='403',decision=False)])
        self.assertEqual(r['b_pdp_deny_count'],1);self.assertEqual(r['b_pdp_deny_rate'],1)
    def test_HTTP_403_without_PDP_is_unknown(self):
        r=window([event(1000,code='403')])
        self.assertEqual(r['b_pdp_deny_count'],0)
        self.assertTrue(math.isnan(r['b_pdp_deny_rate']))
    def test_duplicates_merge_but_distinct_hops_remain(self):
        a=event(1000,'opa',code=None,decision=False)
        b=dict(a,ts=1001,dst='spiffe://ztlab.local/aws/workshop')
        r=window([a,dict(a,ts=1000.1),b])
        self.assertEqual(r['b_pdp_deny_count'],2)
    def test_conflicting_OPA_cannot_silently_choose_first(self):
        a=event(1000,'opa',code=None,decision=False)
        with self.assertRaisesRegex(ValueError,'Conflicting'):
            contract.canonical([a,dict(a,ts=1000.1,decision=True)])
    def test_public_and_private_IDs_are_all_objects(self):
        p='/community/api/v2/community/posts/AbCdEfGhIjKlMnOpQrStUv'
        self.assertIn('posts:AbCdEfGhIjKlMnOpQrStUv',contract.object_ids(p))
        self.assertEqual(contract.normalized_path(p),'/community/api/v2/community/posts/{id}')
        self.assertIn('report_id:7',contract.object_ids('/reports?report_id=7'))
        self.assertEqual(window([event(1000,path=p)])['n_obj'],1)
    def test_unknown_principal_does_not_become_same_cloud(self):
        e=event(1000,'opa',code=None,decision=True);e['src']='10.0.0.1'
        r=window([e]);self.assertEqual(r['b_n_pair'],0);self.assertTrue(math.isnan(r['b_xcloud_ratio']))
    def test_unknown_OPA_label_is_not_denial(self):
        parse=contract.strict_opa_parser({})
        for label,expected in [('unknown',None),('',None),('FALSE',None),('false',False),('true',True)]:
            record=dict(ts_ns='1000000000000',labels={'opa_result':label},line=json.dumps({'input':{}}))
            self.assertIs(parse(json.dumps(record))['decision'],expected)
        record['line']=json.dumps({'input':{},'result':True})
        record['labels']['opa_result']='unknown'
        self.assertIs(parse(json.dumps(record))['decision'],True)

    def test_future_events_cannot_change_closed_window(self):
        current=[event(1000)]
        a=window(current);b=window(current+[event(1250,rid='later',path='/vehicles/999')])
        for col in contract.A_COLS+contract.B_COLS:
            if isinstance(a[col],float) and math.isnan(a[col]):self.assertTrue(math.isnan(b[col]))
            else:self.assertEqual(a[col],b[col],col)


class QualityTests(unittest.TestCase):
    def fixture(self):
        p=json.loads((ROOT/'docs/MATCHED-BOLA-V3-2026-11-15.json').read_text());plan=pilot.make_plan(p)
        rows=[]
        t=2000.
        for episode in plan:
            t+=360
            for i in range(episode['request_count']):
                if i:t+=episode['intervals'][i-1]+.1
                rows.append(dict(episode_id=episode['episode_id'],request_id=f'{episode["episode_id"]}-{i}',
                    entity=episode['actor'],owner=episode['owner'],verified_label=episode['label'],
                    workflow=episode['workflow'],pattern=episode['pattern'],familiarity=episode['familiarity'],
                    variant_group=episode['variant_group'],phase='measurement',http_code=200,curl_exit=0,start=t,end=t+.1,
                    method='GET',path='/identity/api/v2/vehicle/'+episode['owner']+'-vehicle/location',
                    object_id=episode['owner']+'-vehicle',object_first_direct_read=i==0 and episode['expected_new_objects']==1,
                    response_sha256='a'*64))
        return rows,plan
    def test_complete_matched_data_passes(self):
        rows,plan=self.fixture();self.assertTrue(quality.validate(rows,plan)['passed'])
    def test_all_HTTP_200_cannot_hide_missing_normal_workflow(self):
        rows,plan=self.fixture();rows=[r for r in rows if r['verified_label']=='attack']
        self.assertFalse(quality.validate(rows,plan)['passed'])
    def test_benign_only_plan_cannot_approve_itself(self):
        rows,plan=self.fixture();plan=[e for e in plan if e['label']=='benign'];rows=[r for r in rows if r['verified_label']=='benign']
        self.assertFalse(quality.validate(rows,plan)['passed'])
    def test_200_without_response_verification_fails(self):
        rows,plan=self.fixture();rows[0].pop('response_sha256')
        self.assertFalse(quality.validate(rows,plan)['passed'])
    def test_failed_quality_prevents_any_extraction(self):
        rows,plan=self.fixture();rows=[r for r in rows if r['verified_label']=='attack']
        with tempfile.TemporaryDirectory() as tmp,patch.object(entry.matched,'build_dataset') as extract:
            root=Path(tmp);(root/'plan.json').write_text(json.dumps(plan))
            requests=root/'requests.jsonl';requests.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            with self.assertRaisesRegex(ValueError,'quality failed'):
                entry.build(root/'raw',requests,root/'dataset')
            extract.assert_not_called();self.assertFalse((root/'dataset').exists())
    def test_default_builder_uses_native_contract_and_records_schema(self):
        rows,plan=self.fixture()
        def fake_build(raw,requests,out):
            self.assertIs(ab.window_features,contract.window_features)
            self.assertIs(ab.deduplicate,contract.canonical)
            self.assertIs(entry.matched.object_ids,contract.object_ids)
            out.mkdir();return {'trace_quality':{'passed':True}}
        old=ab.window_features
        with tempfile.TemporaryDirectory() as tmp,patch.object(entry.matched,'build_dataset',fake_build):
            root=Path(tmp);(root/'plan.json').write_text(json.dumps(plan));requests=root/'requests.jsonl'
            requests.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            r=entry.build(root/'raw',requests,root/'dataset')
            self.assertEqual(r['feature_schema'],contract.SCHEMA)
            self.assertEqual(json.loads((root/'dataset/feature-schema.json').read_text())['B_original'],ab.B_CORE)
        self.assertIs(ab.window_features,old)

    def test_empty_own_object_cannot_pass_with_HTTP_200(self):
        rows,plan=self.fixture();rows[0]['object_id']=''
        self.assertFalse(quality.validate(rows,plan)['passed'])

    def test_missing_timestamp_fails(self):
        rows,plan=self.fixture();rows[0].pop('start')
        self.assertFalse(quality.validate(rows,plan)['passed'])

    def test_false_familiarity_flag_fails_even_when_unique_counts_match(self):
        rows,plan=self.fixture();rows[1]['object_first_direct_read']=True
        self.assertFalse(quality.validate(rows,plan)['passed'])

    def test_actual_pacing_drift_fails(self):
        rows,plan=self.fixture();rows[1]['start']+=20;rows[1]['end']+=20
        self.assertFalse(quality.validate(rows,plan)['passed'])

    def test_missing_transport_status_fails(self):
        rows,plan=self.fixture();rows[0].pop('curl_exit')
        self.assertFalse(quality.validate(rows,plan)['passed'])

    def test_end_to_end_default_builder_writes_corrected_feature_tables(self):
        rows,plan=self.fixture()
        ids={actor:f'00000000-0000-0000-0000-{i:012d}'
             for i,actor in enumerate(sorted({e['actor'] for e in plan}),1)}
        t=2000.;prior_episode=None;index_in_episode=0
        for r in rows:
            if r['episode_id']!=prior_episode:
                t+=360;index_in_episode=0;prior_episode=r['episode_id']
            else:t+=next(e for e in plan if e['episode_id']==r['episode_id'])['intervals'][index_in_episode-1]+.1
            r.update(start=t,end=t+.1,object_id=ids[r['owner']],
                     path='/identity/api/v2/vehicle/'+ids[r['owner']]+'/location')
            index_in_episode+=1
        warm=[dict(request_id='warm-'+actor,entity=actor,method='GET',
                   path='/identity/api/v2/user/dashboard',start=0,end=.1,http_code=200,
                   phase='warmup',verified_label='benign',response_sha256='a'*64)
              for actor in ids]
        rows=warm+rows
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);raw=root/'c0001-fixture';raw.mkdir()
            (root/'plan.json').write_text(json.dumps(plan))
            ledger=root/'requests.jsonl';ledger.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            (root/'pilot.json').write_text(json.dumps(dict(end=t+360,quality={'passed':True})))
            with gzip.open(raw/'opa.jsonl.gz','wt') as f:
                for r in rows:
                    body={'input':{'attributes':{'request':{'http':{'headers':{
                        'x-correlation-id':r['request_id'],'x-request-id':r['request_id']}}}}}}
                    f.write(json.dumps({'line':json.dumps(body)})+'\n')
            def extract(task):
                chunk,cache=task
                with gzip.open(cache/(chunk.name+'.jsonl.gz'),'wt') as f:
                    for r in rows:
                        for stream in ['envoy','opa']:
                            e=event(r['start'],stream,r['request_id'],'200' if stream=='envoy' else None,
                                    True if stream=='opa' else None,r['path'])
                            e['entity']=r['entity']
                            f.write(json.dumps([sorted(e[k]) if k=='objs' else e.get(k) for k in ab.CACHE_FIELDS])+'\n')
                return {'schema':1}
            with patch.object(ab,'extract_one',extract):
                result=entry.build(raw,ledger,root/'dataset')
            self.assertEqual(result['collection_quality']['matched_pairs'],12)
            self.assertTrue(result['trace_quality']['passed'])
            self.assertTrue((root/'dataset/feature-schema.json').exists())
            import csv
            with gzip.open(next((root/'dataset/features').glob('*.csv.gz')),'rt') as f:
                records=list(csv.DictReader(f))
            measured=[r for r in records if r['run_id']]
            self.assertEqual({r['label'] for r in measured},{'attack','benign'})
            self.assertTrue(all(int(r['n_obj'])==1 for r in measured))
            self.assertTrue(all(float(r['b_pdp_deny_rate'])==0 for r in measured))

if __name__=='__main__':unittest.main()
