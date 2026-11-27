import gzip
import tempfile
from unittest.mock import patch
import json
from pathlib import Path
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'ml')]
import matched_bola_v2 as design
import matched_features_v2 as features
import features_v2 as old

class DesignTests(unittest.TestCase):
    def protocol(self):return json.loads((ROOT/'docs/MATCHED-BOLA-V2-2026-11-15.json').read_text())
    def test_each_actor_has_matched_arms_and_no_budget_shortcut(self):
        protocol=self.protocol();plan=design.make_plan(protocol)
        pairs={}
        for e in plan:pairs.setdefault(e['pair_id'],[]).append(e)
        self.assertEqual(len(plan),12)
        for arms in pairs.values():
            self.assertEqual({e['label'] for e in arms},{'attack','benign'})
            for key in ['actor','workflow','pattern','intervals','request_count','distinct_objects','familiarity','expected_new_objects']:
                self.assertEqual(arms[0][key],arms[1][key])
            self.assertTrue(all((e['owner']==e['actor'])==(e['label']=='benign') for e in arms))
        self.assertEqual(plan,design.make_plan(protocol))
    def test_keepalive_only_idle_actors_and_fails_closed(self):
        import time
        calls=[]
        class C:
            last_seen={'a':time.time(),'b':time.time()-1000,'c':time.time()-2000}
            def request(self,user,method,path,payload=None,phase='setup',**m):
                calls.append((user,phase)); return 200,{},{'entity':user}
            def record(self,row): pass
        design.keepalive(C(),['a','b','c'],skip=('c',))
        self.assertEqual(calls,[('b','keepalive')])
        class Bad(C):
            def request(self,*a,**k): return 401,{},{}
        with self.assertRaises(RuntimeError): design.keepalive(Bad(),['b'])

    def test_no_overlapping_window_gap(self):
        p=self.protocol();p['gap_seconds']=299
        with self.assertRaises(ValueError):design.make_plan(p)
    def test_http_200_is_not_ground_truth(self):
        f={'email':'a@x','vin':'vin-a'}
        self.assertEqual(design.classify_response('vehicle_location','a','a',f,200,{}),'unverified')
        self.assertEqual(design.classify_response('vehicle_location','b','a',f,200,{'email':'a@x'}),'attack')
        self.assertEqual(design.classify_response('mechanic_report','a','a',f,200,{'vehicle':{'vin':'vin-a'}}),'benign')
        self.assertEqual(design.classify_response('mechanic_report','b','a',f,403,{}),'unverified')
    def test_missing_arm_never_passes(self):
        self.assertFalse(design.validate_balance([],design.make_plan(self.protocol()))['passed'])
    def test_public_objects_are_counted_without_mutating_frozen_parser(self):
        path='/community/api/v2/community/posts/AbCdEfGhIjKlMnOpQrStUv'
        before=old.object_ids(path)
        self.assertIn('posts:AbCdEfGhIjKlMnOpQrStUv',features.object_ids(path))
        self.assertEqual(old.object_ids(path),before)
    def row(self,label='attack',phase='measurement',rid='r'):
        return dict(request_id=rid,entity='u',method='GET',path='/p',http_code=200,
                    verified_label=label,phase=phase,episode_id='e',variant_group='train:burst')
    def event(self,rid='r',stream='envoy'):
        return dict(req_id=rid,entity='u',method='GET',path='/p',stream=stream,code='200',
                    src='spiffe://ztlab.local/aws/bff',dst='spiffe://ztlab.local/openstack/identity',decision=True)
    def test_unknown_request_does_not_become_benign(self):
        labels=features.RequestLabels([self.row()])
        self.assertEqual(labels.label('u',0,300,[self.event('unknown')],None)[0],'attack_idle')
    def test_setup_and_mixed_episodes_are_excluded(self):
        row=self.row(phase='precondition')
        self.assertEqual(features.RequestLabels([row]).label('u',0,300,[self.event()],None)[0],'attack_idle')
        a=self.row();b=self.row('benign',rid='s');b['episode_id']='other'
        self.assertEqual(features.RequestLabels([a,b]).label('u',0,300,[self.event(),self.event('s')],None)[0],'attack_idle')
    def test_verified_attack_and_background_window_keeps_attack(self):
        a=self.row();b=self.row('benign','warmup','s')
        label,run=features.RequestLabels([a,b]).label('u',0,300,[self.event(),self.event('s')],None)
        self.assertEqual(label,'attack');self.assertEqual(run['run_id'],'e')
    def test_duplicate_ids_and_unknown_outcomes_rejected(self):
        with self.assertRaises(ValueError):features.RequestLabels([self.row(),self.row()])
        with self.assertRaises(ValueError):features.RequestLabels([self.row('unverified')])
    def test_coverage_requires_OPA_and_HTTP_for_every_small_episode(self):
        row=self.row();http=self.event();opa=self.event(stream='opa')
        self.assertFalse(features.trace_quality([http],[row])['passed'])
        self.assertTrue(features.trace_quality([http,opa],[row])['passed'])
        opa['entity']='wrong-user'
        self.assertFalse(features.trace_quality([http,opa],[row])['passed'])

    def test_transport_id_resolution_is_exact_and_rejects_ambiguity(self):
        with tempfile.TemporaryDirectory() as folder:
            raw=Path(folder)
            def write(ids):
                with gzip.open(raw/'opa.jsonl.gz','wt') as f:
                    for rid in ids:
                        body={'input':{'attributes':{'request':{'http':{'headers':{
                            'x-correlation-id':'r','x-request-id':rid}}}}}}
                        f.write(json.dumps({'line':json.dumps(body)})+'\n')
            write(['transport-id'])
            resolved=features.resolve_request_ids(raw,[self.row()])
            self.assertEqual(resolved[0]['request_id'],'transport-id')
            self.assertEqual(resolved[0]['client_correlation_id'],'r')
            write(['transport-a','transport-b'])
            with self.assertRaisesRegex(ValueError,'Ambiguous'):
                features.resolve_request_ids(raw,[self.row()])

    def test_full_pilot_simulation_has_both_arms_new_reports_and_known_vehicles(self):
        class Clock:
            value=10000
            def now(self):return self.value
            def sleep(self,seconds):self.value+=seconds
        clock=Clock()
        class FakeClient:
            def __init__(self,config,out):self.out=out;self.n=0;self.reports={};self.report_n=0;self.last_seen={}
            def record(self,row):
                with (self.out/'requests.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
            def request(self,user,method,path,payload=None,phase='setup',**meta):
                self.n+=1;clock.value+=.1;self.last_seen[user]=clock.now()
                row=dict(sequence=self.n,request_id=str(self.n),entity=user,method=method,path=path,
                         start=clock.now(),end=clock.now()+.01,http_code=200,phase=phase,
                         response_sha256='a'*64,**meta)
                if path.endswith('/vehicle/vehicles'):
                    body=[dict(uuid=user+'-id',vin=user+'-vin')]
                elif '/vehicle/' in path:
                    owner=path.split('/vehicle/')[1].split('/')[0].removesuffix('-id')
                    body={'email':owner+'@ztlab.local'}
                elif path.endswith('/mechanic/'):
                    body={'mechanics':[{'mechanic_code':'m'}]}
                elif method=='POST':
                    self.report_n+=1;self.reports[self.report_n]=payload['vin']
                    body={'response_from_mechanic_api':{'id':self.report_n}}
                elif 'report_id=' in path:
                    rid=int(path.split('report_id=')[1]);body={'vehicle':{'vin':self.reports[rid]}}
                elif 'posts/recent' in path:body={'posts':[{'id':'p1'}]}
                else:body={}
                return 200,body,row
        protocol=self.protocol();protocol['workflows']=['vehicle_location','mechanic_report'];protocol['warmup_seconds']=0;protocol['minimum_history_seconds']=0
        with tempfile.TemporaryDirectory() as folder,patch.object(design,'Client',FakeClient), \
             patch.object(design,'verify_trace_probe'),patch.object(design.time,'time',clock.now), \
             patch.object(design.time,'monotonic',clock.now),patch.object(design.time,'sleep',clock.sleep):
            result=design.run(protocol,{'mechanic_api':'fixture'},Path(folder)/'pilot')
            self.assertTrue(result['quality']['passed'])
            self.assertEqual(result['quality']['measured_requests'],96)
            self.assertTrue(all(v=={'benign':16,'attack':16} or v=={'attack':16,'benign':16}
                                for v in result['quality']['per_actor'].values()))
            rows=[json.loads(x) for x in (Path(folder)/'pilot/requests.jsonl').read_text().splitlines()]
            self.assertFalse(any(r['phase']=='precondition' for r in rows))
            ka=[r for r in rows if r['phase']=='keepalive']
            self.assertTrue(ka)  # idle actors get refreshed
            # no actor is ever silent for >25 min (Keycloak idle limit is 30)
            for actor in protocol['actors']:
                ts=sorted(r['start'] for r in rows if r['entity']==actor)
                self.assertLess(max(b-a for a,b in zip(ts,ts[1:])),1500)
            vehicle_rows=[r for r in rows if r['phase']=='measurement' and r['workflow']=='vehicle_location']
            self.assertEqual(sum(r['object_first_direct_read'] for r in vehicle_rows),6)
            report_rows=[r for r in rows if r['phase']=='measurement' and r['workflow']=='mechanic_report']
            for rid in {r['object_id'] for r in report_rows}:
                self.assertEqual(sum(r['object_id']==rid for r in report_rows),2)

    def test_end_to_end_features_use_request_truth_and_count_public_objects(self):
        row=self.row();row.update(start=2000,end=2001)
        warm=self.row('benign','warmup','warm');warm.update(start=0,end=1,path='/community/api/v2/community/posts/AbCdEfGhIjKlMnOpQrStUv')
        rows=[warm,row]
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);raw=root/'c0001-fixture';raw.mkdir()
            with gzip.open(raw/'opa.jsonl.gz','wt') as f:
                for r in rows:
                    body={'input':{'attributes':{'request':{'http':{'headers':{
                        'x-correlation-id':r['request_id'],'x-request-id':r['request_id']}}}}}}
                    f.write(json.dumps({'line':json.dumps(body)})+'\n')
            ledger=root/'requests.jsonl';ledger.write_text(''.join(json.dumps(r)+'\n' for r in rows))
            (root/'pilot.json').write_text(json.dumps({'end':2400,'quality':{'passed':True}}))
            def extract(task):
                chunk,cache=task
                with gzip.open(cache/(chunk.name+'.jsonl.gz'),'wt') as f:
                    for r in rows:
                        for stream in ['envoy','opa']:
                            e=dict(self.event(r['request_id'],stream),ts=r['start']+.1,entity_type='user',
                                   path=r['path'],bytes=100,rt=1,posture=None,acr='',objs=sorted(features.object_ids(r['path'])))
                            f.write(json.dumps([e.get(k) for k in features.ab.CACHE_FIELDS])+'\n')
                return {'schema':1}
            original_label=old.label_window
            with patch.object(features.ab,'extract_one',extract):
                result=features.build_dataset(raw,ledger,root/'dataset')
            self.assertTrue(result['trace_quality']['passed'])
            import csv
            table=next((root/'dataset/features').glob('*.csv.gz'))
            with gzip.open(table,'rt') as f:values=list(csv.DictReader(f))
            self.assertIn('attack',{r['label'] for r in values})
            self.assertTrue(any(r['label']=='benign' and int(r['n_obj'])==1 for r in values))
            self.assertIs(old.label_window,original_label)

    def test_active_old_generator_blocks_before_any_network_call(self):
        class Proc:
            def read_bytes(self):return b'bash\0tests/crapi_load_n1.sh\0'
        with tempfile.TemporaryDirectory() as folder,patch.object(design.Path,'glob',return_value=[Proc()]), \
             patch.object(design.subprocess,'run') as network:
            with self.assertRaisesRegex(RuntimeError,'Another traffic generator'):
                design.Client({},Path(folder)).request('u','GET','/p')
            network.assert_not_called()

    def test_first_read_stage_precedes_known_stage_for_every_actor(self):
        plan=design.make_plan(self.protocol())
        for actor in self.protocol()['actors']:
            stages=[e['familiarity'] for e in plan if e['actor']==actor]
            self.assertEqual(stages,['first_direct_read','first_direct_read','previously_read','previously_read'])

if __name__=='__main__':unittest.main()
