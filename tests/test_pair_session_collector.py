import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'ml')]
import pair_session_collector as session
import matched_bola_v3 as design
import audit_pilot_timing as timing


class SessionTests(unittest.TestCase):
    def fixture(self, root, budget=1500):
        p=json.loads((ROOT/'docs/MATCHED-BOLA-V3-2026-11-15.json').read_text())
        plan=design.make_plan(p)
        (root/'protocol.json').write_text(json.dumps(p))
        (root/'plan.json').write_text(json.dumps(plan))
        return session.PairSessionClient({'pair_session_budget_seconds':budget},root),plan

    def test_idle_37_minutes_reauthenticates_once_per_pair_and_washes_out(self):
        class Clock:
            value=10000
            def now(self):return self.value
            def sleep(self,seconds):self.value+=seconds
        clock=Clock();calls=[]
        def request(client,user,method,path,payload=None,phase='setup',**meta):
            calls.append((phase,clock.now()))
            return 200,{},dict(entity=user,phase=phase,start=clock.now(),end=clock.now())
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(session.time,'time',clock.now),patch.object(session.time,'monotonic',clock.now), \
             patch.object(session.time,'sleep',clock.sleep), \
             patch.object(session.verified.EvidenceClient,'request',request), \
             patch.object(session.transport,'ensure_isolation'):
            client,plan=self.fixture(Path(tmp))
            with patch.object(client,'login') as login:
                # The actor may be idle much longer than the live SSO idle TTL.
                clock.sleep(2220)
                for e in plan[:2]:
                    client.request(e['actor'],'GET','/location',phase='measurement',pair_id=e['pair_id'])
                    clock.sleep(360)
                self.assertEqual(login.call_count,1)
                self.assertEqual(calls[0][0],'setup')
                self.assertGreaterEqual(calls[1][1]-calls[0][1],360)
                clock.sleep(2220)
                e=plan[2]
                client.request(e['actor'],'GET','/location',phase='measurement',pair_id=e['pair_id'])
                self.assertEqual(login.call_count,2)

    def test_expired_pair_stops_without_midmeasurement_reauthentication(self):
        with tempfile.TemporaryDirectory() as tmp:
            client,plan=self.fixture(Path(tmp))
            client.active_pair=plan[0]['pair_id'];client.pair_deadline=0
            with patch.object(client,'login') as login,patch.object(session.verified.EvidenceClient,'request') as network:
                with self.assertRaisesRegex(RuntimeError,'budget exhausted'):
                    client.request('actor','GET','/location',phase='measurement',pair_id=client.active_pair)
                login.assert_not_called();network.assert_not_called()

    def test_login_failure_sends_no_measurement(self):
        with tempfile.TemporaryDirectory() as tmp:
            client,plan=self.fixture(Path(tmp))
            with patch.object(client,'login',side_effect=RuntimeError('fixture')), \
                 patch.object(session.transport,'ensure_isolation'), \
                 patch.object(session.verified.EvidenceClient,'request') as network:
                with self.assertRaises(RuntimeError):
                    client.request('actor','GET','/location',phase='measurement',pair_id=plan[0]['pair_id'])
                network.assert_not_called()

    def test_long_pair_is_rejected_before_traffic(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError,'session budget'):
                self.fixture(Path(tmp),budget=600)

    def test_full_run_uses_twelve_fresh_sessions_for_twenty_four_episodes(self):
        class Clock:
            value=10000
            def now(self):return self.value
            def sleep(self,seconds):self.value+=seconds
        clock=Clock();counter=[0];logins=[]
        def request(client,user,method,path,payload=None,phase='setup',**meta):
            counter[0]+=1;clock.value+=.1
            row=dict(request_id=str(counter[0]),entity=user,method=method,path=path,
                     start=clock.now(),end=clock.now(),http_code=200,curl_exit=0,
                     response_sha256='a'*64,phase=phase,**meta)
            if path.endswith('/vehicle/vehicles'):
                body=[dict(uuid=user+'-id',vin=user+'-vin')]
            elif '/vehicle/' in path:
                owner=path.split('/vehicle/')[1].split('/')[0].removesuffix('-id')
                body=dict(email=owner+'@ztlab.local',carId=owner+'-id',vehicleLocation=dict(latitude=10,longitude=106))
            elif 'posts/recent' in path:body=dict(posts=[dict(id='publicObject')])
            else:body={}
            return 200,body,row
        protocol=json.loads((ROOT/'docs/MATCHED-BOLA-V3-2026-11-15.json').read_text())
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(session.time,'time',clock.now),patch.object(session.time,'monotonic',clock.now), \
             patch.object(session.time,'sleep',clock.sleep), \
             patch.object(session.verified.EvidenceClient,'request',request), \
             patch.object(session.PairSessionClient,'login',lambda self,user:logins.append(user)), \
             patch.object(session.transport,'verify_trace_probe'), \
             patch.object(session.transport,'ensure_isolation'), \
             patch.object(session.verified,'replay',return_value={'passed':True}):
            out=Path(tmp)/'pilot'
            result=session.run(protocol,{'pair_session_budget_seconds':1500},out)
            self.assertTrue(result['quality']['passed'])
            self.assertEqual(result['quality']['episodes'],24)
            self.assertEqual(result['quality']['measured_requests'],96)
            self.assertEqual(len(logins),12)
            rows=[json.loads(line) for line in (out/'requests.jsonl').read_text().splitlines()]
            self.assertFalse(any(r['phase']=='keepalive' for r in rows))
            self.assertEqual(len((out/'session-events.jsonl').read_text().splitlines()),12)


class TimingTests(unittest.TestCase):
    def event(self,stream,ts,**kw):
        return dict(stream=stream,ts=ts,entity='u',req_id='id',method='GET',path='/p',**kw)

    def test_boundary_hops_anchor_only_to_exact_http_request(self):
        events=[self.event('envoy',299.9),self.event('opa',300.1)]
        result,counts=timing.align(events)
        self.assertEqual([r['ts'] for r in result],[299.9,299.9])
        self.assertEqual(counts['anchored_opa'],1)
        self.assertEqual(events[1]['ts'],300.1) # original is immutable

    def test_late_ambiguous_and_different_user_records_are_never_guessed(self):
        for other in [dict(entity='other'),dict(path='/other'),dict(ts=310),dict(req_id='other')]:
            opa=self.event('opa',300.1);opa.update(other)
            result,counts=timing.align([self.event('envoy',299.9),opa])
            self.assertEqual(counts['unmatched_or_late_opa'],1)
        _,counts=timing.align([self.event('envoy',299.9),self.event('envoy',299.8),self.event('opa',300.1)])
        self.assertEqual(counts['unmatched_or_late_opa'],1)


if __name__=='__main__':unittest.main()
