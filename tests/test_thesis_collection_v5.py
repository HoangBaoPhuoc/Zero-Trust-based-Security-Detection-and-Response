import hashlib
import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'ml')]
import thesis_collection_v5 as v5
import thesis_collection_v4 as v4
import matched_bola_v2 as transport
import crapi_bola_truth as legacy


class Tests(unittest.TestCase):
    def test_legacy_smoke_requires_exact_vehicle_owner_and_coordinates(self):
        body=dict(carId='car',email='owner@lab',vehicleLocation=dict(latitude=10,longitude=106))
        self.assertTrue(legacy.vehicle_disclosed(200,body,'car','owner@lab','actor@lab'))
        for bad in ({'email':'owner@lab'},dict(body,carId='wrong'),dict(body,email='other@lab'),
                    dict(body,vehicleLocation={'latitude':91,'longitude':106})):
            self.assertFalse(legacy.vehicle_disclosed(200,bad,'car','owner@lab','actor@lab'))

    def test_actor_summary_must_match_exported_authenticated_login(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d);sid='server-session';key=hashlib.sha256(sid.encode()).hexdigest()
            proof=dict(session_id=key,actor='u',email='u@lab',roles=['crapi-user'])
            (p/'actor-sessions.jsonl').write_text(json.dumps(proof)+'\n')
            def write(body):
                with gzip.open(p/'bff.jsonl.gz','wt') as f:f.write(json.dumps({'line':json.dumps(body)})+'\n')
            body=dict(event='user_login',sid=sid,username='u',email='u@lab',roles=['crapi-user'])
            write(body);self.assertTrue(v5.audit_exported_sessions(p,p)['passed'])
            write(dict(body,roles=['crapi-user','crapi-admin']))
            with self.assertRaisesRegex(ValueError,'contradicts'):v5.audit_exported_sessions(p,p)
            write(dict(body,sid='other'))
            with self.assertRaisesRegex(ValueError,'missing'):v5.audit_exported_sessions(p,p)

    def test_ordinary_user_requires_exact_identity_and_no_privileged_roles(self):
        b=dict(event='user_login',sid='s',username='u',email='u@lab',roles=['crapi-user'])
        self.assertTrue(v5.ordinary_login(b,'u','u@lab','s'))
        for key,value in [('username','other'),('email','other@lab'),('sid','other'),
                          ('roles',[]),('roles',['crapi-user','crapi-admin']),
                          ('roles',['crapi-user','crapi-mechanic']),('event','token_refreshed')]:
            self.assertFalse(v5.ordinary_login(dict(b,**{key:value}),'u','u@lab','s'))

    def setup_client(self,root):
        (root/'fixtures-offline.json').write_text(json.dumps({'owners':{'b':dict(vehicle_id='b-car',email='b@lab')}}))
        return v4.Client({},root)

    def measured(self):
        return dict(request_id='r',entity='a',owner='b',phase='measurement',workflow='vehicle_location',
                    object_id='b-car',method='GET',path='/identity/api/v2/vehicle/b-car/location',
                    http_code=200,curl_exit=0,verified_label='attack')

    def test_invalid_measurement_stops_immediately_and_keeps_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);c=self.setup_client(root);r=self.measured();c.capture_response({},r)
            with self.assertRaisesRegex(RuntimeError,'verification'):c.record(r)
            saved=json.loads((root/'requests.jsonl').read_text())
            self.assertEqual(saved['actual_outcome'],'unverified_response')
            self.assertEqual(json.loads((root/saved['response_evidence_file']).read_text()),{})

    def test_curl_failure_keeps_its_own_body_not_previous_body(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);c=self.setup_client(root)
            c.config=dict(ca='x',cert='x',key='x',resolve='x',jars={'a':'x'},user_agent='x',base='https://lab')
            c.pending={'old':'must not reuse'}
            result=subprocess.CompletedProcess([],28,stdout='{"partial":"new"}\n200',stderr='timeout')
            with patch.object(transport,'ensure_isolation'),patch.object(transport.subprocess,'run',return_value=result):
                with self.assertRaises(RuntimeError):
                    c.request('a','GET','/identity/api/v2/vehicle/b-car/location',phase='measurement',
                              owner='b',object_id='b-car',workflow='vehicle_location')
            row=json.loads((root/'requests.jsonl').read_text())
            self.assertEqual(row['curl_exit'],28)
            self.assertEqual(json.loads((root/row['response_evidence_file']).read_text()),{'partial':'new'})

    def test_full_two_workflow_collection_spans_over_six_hours_and_replays(self):
        class Clock:
            value=10000.
            def now(self):return self.value
            def sleep(self,n):self.value+=n
        clock=Clock();reports={};logins=[];warmed=set()
        def login(client,user):
            sid=hashlib.sha256((user+str(len(logins))).encode()).hexdigest();logins.append(user)
            client.session[user]=sid;client.login_age[user]=clock.now()
            proof=dict(actor=user,email=user+'@ztlab.local',roles=['crapi-user'],session_id=sid,
                       evidence_source='trusted_bff_user_login_audit',verified_at=clock.now())
            with (client.out/'actor-sessions.jsonl').open('a') as f:f.write(json.dumps(proof)+'\n')
        def curl(cmd,**kwargs):
            clock.value+=.1
            url=next(x for x in cmd if x.startswith('https://'));user=cmd[cmd.index('--cookie')+1]
            if url.endswith('/vehicle/vehicles'):body=[dict(uuid=user+'-car',vin=user+'-vin')]
            elif '/vehicle/' in url:
                owner=url.split('/vehicle/')[1].split('/')[0].removesuffix('-car')
                body=dict(carId=owner+'-car',email=owner+'@ztlab.local',vehicleLocation=dict(latitude=10,longitude=106))
            elif url.endswith('/mechanic/'):body=dict(mechanics=[dict(mechanic_code='M')])
            elif url.endswith(v4.CREATE_PATH):
                rid=len(reports)+1;p=json.loads(kwargs['input']);reports[rid]=p['vin']
                body=dict(response_from_mechanic_api=dict(id=rid))
            elif 'report_id=' in url:
                rid=int(url.split('report_id=')[1]);vin=reports[rid];owner=vin.removesuffix('-vin')
                body=dict(id=rid,vehicle=dict(vin=vin,owner=dict(email=owner+'@ztlab.local')))
            elif 'posts/recent' in url:
                if user not in warmed:
                    warmed.add(user);return subprocess.CompletedProcess(cmd,0,stdout='{"error":"Unauthorized"}\n401',stderr='')
                body=dict(posts=[dict(id='publicPost')])
            else:body={}
            return subprocess.CompletedProcess(cmd,0,stdout=json.dumps(body)+'\n200',stderr='')
        p=json.loads((ROOT/'docs/THESIS-COLLECTION-V5.example.json').read_text())
        config=dict(ca='x',cert='x',key='x',resolve='x',jars={a:a for a in p['actors']},user_agent='x',base='https://lab',mechanic_api='lab')
        with tempfile.TemporaryDirectory() as d,patch.object(v5.Client,'login',login), \
             patch.object(transport,'ensure_isolation'),patch.object(transport,'verify_trace_probe'), \
             patch.object(transport.subprocess,'run',side_effect=curl), \
             patch.object(transport.time,'time',clock.now),patch.object(transport.time,'monotonic',clock.now), \
             patch.object(transport.time,'sleep',clock.sleep):
            out=Path(d)/'traffic';result=v5.run(p,config,out)
            self.assertTrue(result['quality']['passed'])
            self.assertGreater(result['end']-result['start'],21600)
            rows=[json.loads(x) for x in (out/'requests.jsonl').read_text().splitlines()]
            audit=v5.audit_sessions(out,rows);self.assertEqual(audit['pairs'],20)
            self.assertEqual(result['quality']['measured_requests'],160)
            self.assertTrue(v4.replay(out)['passed'])
            measured=[r for r in rows if r['phase']=='measurement']
            measured[0]['actor_session_id']='missing'
            with self.assertRaises(ValueError):v5.audit_sessions(out,rows)

if __name__=='__main__':unittest.main()
