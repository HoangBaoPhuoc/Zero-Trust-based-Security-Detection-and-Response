"""Replay both BOLA workflows, including denied foreign reads and tampered creation."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'ml')]
import thesis_collection_v4 as collector


class ReplayTests(unittest.TestCase):
    def test_report_disclosure_requires_exact_id_vin_and_owner(self):
        fixture=dict(vin='owner-vin',email='owner@lab')
        body=dict(id=7,vehicle=dict(vin='owner-vin',owner=dict(email='owner@lab')))
        def classify(value, code=200):
            return collector.outcome('mechanic_report','reader','owner',fixture,code,value,'7')
        self.assertEqual(classify(body),'unauthorized_read_verified')
        for report_id in (8,None,True,7.0,{},''):
            with self.subTest(report_id=report_id):
                self.assertEqual(classify(dict(body,id=report_id)),'unverified_response')
        for vehicle in ({'vin':'other-vin','owner':{'email':'owner@lab'}},
                        {'vin':'owner-vin','owner':{'email':'other@lab'}},
                        {'vin':'owner-vin'},None):
            with self.subTest(vehicle=vehicle):
                self.assertEqual(classify(dict(body,vehicle=vehicle)),'unverified_response')
        self.assertEqual(classify({},403),'denied_or_unavailable')
        self.assertEqual(classify(body,401),'authentication_failed')

    def test_replay_rejects_wrong_report_even_when_vin_matches(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp);rows=self.fixture(folder)
            row=next(r for r in rows if r.get('phase')=='measurement'
                     and r['workflow']=='mechanic_report' and r['origin_label']=='benign')
            file=folder/row['response_evidence_file']
            body=json.loads(file.read_text());body['id']+=100000
            file.write_text(json.dumps(body))
            row['response_evidence_sha256']=hashlib.sha256(file.read_bytes()).hexdigest()
            (folder/'requests.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            with self.assertRaisesRegex(ValueError,'Outcome replay mismatch'):
                collector.replay(folder)

    def test_setup_evidence_requires_successful_transport_and_correct_method(self):
        cases=[('inventory','method','POST'),('inventory','curl_exit',28),
               ('creation','method','GET'),('creation','curl_exit',28)]
        for kind,key,value in cases:
            with self.subTest(kind=kind,key=key), tempfile.TemporaryDirectory() as temp:
                folder=Path(temp);rows=self.fixture(folder)
                row=next(r for r in rows if
                         (r['path']=='/identity/api/v2/vehicle/vehicles' if kind=='inventory'
                          else bool(r.get('creation_payload'))))
                row[key]=value
                (folder/'requests.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
                with self.assertRaises(ValueError):collector.replay(folder)

    def test_report_target_cannot_hide_extra_blank_query_parameter(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp);rows=self.fixture(folder)
            row=next(r for r in rows if r.get('phase')=='measurement' and r['workflow']=='mechanic_report')
            row['path']+='&report_id='
            (folder/'requests.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            with self.assertRaises(ValueError):collector.replay(folder)

    def fixture(self,folder):
        protocol=json.loads((ROOT/'docs/THESIS-COLLECTION-V4.example.json').read_text())
        protocol['actors']=protocol['actors'][:2]
        protocol['actor_emails']={a:protocol['actor_emails'][a] for a in protocol['actors']}
        protocol['patterns']={'burst':[2,2,2]};protocol['holdout_patterns']=[]
        plan=collector.make_plan(protocol);rows=[];owners={};reports={};time=10000.;sequence=0
        (folder/'response-evidence').mkdir()
        def add(body,**metadata):
            nonlocal sequence
            sequence+=1;rid=str(sequence)
            encoded=json.dumps(body,sort_keys=True,separators=(',',':')).encode()
            digest=hashlib.sha256(encoded).hexdigest()
            file=folder/'response-evidence'/(rid+'.json');file.write_bytes(encoded)
            row=dict(request_id=rid,phase='setup',method='GET',http_code=200,curl_exit=0,
                response_sha256=digest,response_evidence_file='response-evidence/'+file.name,
                response_evidence_sha256=digest,**metadata)
            rows.append(row);return row
        for actor in protocol['actors']:
            vehicle=actor+'-vehicle';vin=actor+'-vin'
            source=add([{'uuid':vehicle,'vin':vin}],entity=actor,path='/identity/api/v2/vehicle/vehicles')
            owners[actor]=dict(vehicle_id=vehicle,vin=vin,email=protocol['actor_emails'][actor],owner_source_sha256=source['response_sha256'])
        for index,episode in enumerate(plan):
            if episode['workflow']!='mechanic_report':continue
            ids=[str(index*10+i+1) for i in range(episode['distinct_objects'])]
            reports[episode['episode_id']]=ids
            for rid in ids:
                add({'response_from_mechanic_api':{'id':rid}},entity=episode['owner'],
                    path='/workshop/api/merchant/contact_mechanic',creation_payload={'vin':owners[episode['owner']]['vin']})
                rows[-1]['method']='POST'
        seen={actor:set() for actor in protocol['actors']}
        for episode in plan:
            time+=360
            fixture=owners[episode['owner']]
            ids=[fixture['vehicle_id']] if episode['workflow']=='vehicle_location' else reports[episode['episode_id']]
            for i in range(episode['request_count']):
                if i:time+=episode['intervals'][i-1]+.1
                obj=ids[i%len(ids)];key=(episode['workflow'],obj)
                path=('/identity/api/v2/vehicle/'+obj+'/location' if episode['workflow']=='vehicle_location'
                      else '/workshop/api/mechanic/mechanic_report?report_id='+obj)
                body=({'carId':obj,'email':fixture['email'],'vehicleLocation':{'latitude':1,'longitude':2}}
                      if episode['workflow']=='vehicle_location' else
                      {'id':int(obj),'vehicle':{'vin':fixture['vin'],'owner':{'email':fixture['email']}}})
                code=200 if episode['label']=='benign' else 403
                if code==403:body={}
                row=add(body,entity=episode['actor'],path=path,start=time,end=time+.1,
                        owner=episode['owner'],object_id=obj,
                        **{k:episode[k] for k in ['episode_id','workflow','pattern','variant_group','familiarity','pair_id']})
                row.update(phase='measurement',http_code=code,verified_label=episode['label'],origin_label=episode['label'],
                           actual_outcome='own_read_verified' if code==200 else 'denied_or_unavailable',
                           label_contract='request-origin-v4',object_first_direct_read=key not in seen[episode['actor']])
                seen[episode['actor']].add(key)
        (folder/'requests.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
        for name,value in [('fixtures-offline.json',dict(owners=owners,reports=reports)),('plan.json',plan),('protocol.json',protocol)]:
            (folder/name).write_text(json.dumps(value))
        return rows

    def test_both_workflows_replay_denied_attack_without_success_selection(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp);rows=self.fixture(folder)
            result=collector.replay(folder)
            self.assertTrue(result['passed'])
            self.assertGreater(result['quality']['outcomes']['denied_or_unavailable'],0)
            # A forged creation binding cannot establish ownership of a report.
            created=next(r for r in rows if r.get('creation_payload'))
            created['creation_payload']['vin']='foreign-vin'
            (folder/'requests.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            with self.assertRaisesRegex(ValueError,'creation/owner'):collector.replay(folder)


if __name__=='__main__':unittest.main()
