import gzip
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'ml'),str(ROOT/'tests')]
import loki_export_verified as exporter
import verified_bola_collector as collector
import verified_collection as verified


def source(entries):
    def fetch(a,b,limit):
        rows=[(str(t),v) for t,v in sorted(entries) if a<=t<b][:limit]
        return [dict(stream={'job':'fixture'},values=rows)] if rows else []
    return fetch


class ExportTests(unittest.TestCase):
    def test_half_open_boundary_without_duplicate_or_loss(self):
        rows=list(exporter.interval(source([(1,'a'),(2,'b'),(3,'c'),(4,'outside')]),1,4,2))
        self.assertEqual([r['line'] for r in rows],['a','b','c'])
    def test_tied_page_boundary_never_silently_skips(self):
        entries=[(1,'a'),(2,'b'),(2,'c'),(3,'d')]
        rows=list(exporter.interval(source(entries),0,4,3))
        self.assertEqual(len(rows),4)
    def test_unsplittable_timestamp_fails_closed(self):
        with self.assertRaisesRegex(ValueError,'Saturated'):
            list(exporter.interval(source([(2,'a'),(2,'b'),(2,'c')]),2,3,3))
    def test_query_failure_cannot_be_success(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(exporter,'query',side_effect=TimeoutError('fixture')):
            p=Path(tmp)/'raw'
            with self.assertRaises(TimeoutError):exporter.export('unused',0,1,p)
            self.assertFalse(json.loads((p/'export-audit.json').read_text())['passed'])
    def test_out_of_range_results_fail(self):
        with self.assertRaisesRegex(ValueError,'out-of-range'):
            list(exporter.interval(lambda *args:[dict(stream={},values=[['10','outside']])],0,1,4))
    def test_export_success_and_required_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'raw'
            with patch.object(exporter,'query',return_value=[dict(stream={},values=[['1','body']])]):
                audit=exporter.export('unused',0,.000000002,p)
            self.assertTrue(audit['passed'])
            with gzip.open(p/'opa.jsonl.gz','rt') as f:self.assertEqual(len(list(f)),1)
    def test_empty_required_stream_fails(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(exporter,'query',return_value=[]):
            with self.assertRaisesRegex(ValueError,'empty'):exporter.export('unused',0,1,Path(tmp)/'raw')


class EvidenceTests(unittest.TestCase):
    def fixture(self,root):
        rows=[];owners={};(root/'response-evidence').mkdir()
        def add(rid,entity,path,body,**kw):
            raw=json.dumps(body).encode();p=root/'response-evidence'/f'{rid}.json';p.write_bytes(raw)
            row=dict(request_id=rid,entity=entity,path=path,http_code=200,phase='setup',
                response_sha256=hashlib.sha256(raw).hexdigest(),response_evidence_file='response-evidence/'+p.name,
                response_evidence_sha256=hashlib.sha256(raw).hexdigest(),**kw)
            rows.append(row);return row
        for actor in ('a','b'):
            r=add('own-'+actor,actor,'/identity/api/v2/vehicle/vehicles',[dict(uuid=actor+'-car',vin=actor+'-vin')])
            owners[actor]=dict(vehicle_id=actor+'-car',vin=actor+'-vin',email=actor+'@lab',owner_source_sha256=r['response_sha256'])
        r=add('measurement','a','/identity/api/v2/vehicle/b-car/location',{'email':'b@lab','carId':'b-car','vehicleLocation':{'latitude':10,'longitude':106}},
              owner='b',workflow='vehicle_location',object_id='b-car',verified_label='attack')
        r['phase']='measurement'
        for name,body in [('plan.json',[]),('protocol.json',{}),('fixtures-offline.json',{'owners':owners})]:
            (root/name).write_text(json.dumps(body))
        (root/'requests.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
        return rows
    def test_replay_verifies_ownership_and_actual_response(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.fixture(root);audit=collector.replay(root)
            self.assertTrue(audit['passed']);self.assertEqual(audit['measured_requests'],1)
    def test_modified_response_cannot_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);self.fixture(root);(root/'response-evidence/measurement.json').write_text('{}')
            with self.assertRaisesRegex(ValueError,'digest'):collector.replay(root)
    def test_wrong_response_vehicle_fails_even_with_matching_email(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);rows=self.fixture(root);p=root/'response-evidence/measurement.json'
            p.write_text(json.dumps({'email':'b@lab','carId':'different-car'}));rows[-1]['response_evidence_sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
            (root/'requests.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            with self.assertRaisesRegex(ValueError,'different vehicle'):collector.replay(root)
    def test_missing_evidence_blocks_before_feature_extraction(self):
        with tempfile.TemporaryDirectory() as tmp,patch.object(verified.features,'build') as build:
            root=Path(tmp);self.fixture(root)
            with self.assertRaises(FileNotFoundError):verified.build(root/'raw',root/'requests.jsonl',root/'dataset')
            build.assert_not_called()
    def test_email_only_is_not_verified_location_disclosure(self):
        fixture=dict(vehicle_id='b-car',email='b@lab')
        self.assertEqual(collector.classify_response('vehicle_location','a','b',fixture,200,{'email':'b@lab'}),'unverified')

    def test_location_payload_is_bound_to_expected_vehicle(self):
        fixture=dict(vehicle_id='b-car',email='b@lab')
        body=dict(email='b@lab',carId='b-car',vehicleLocation=dict(latitude=10,longitude=106))
        self.assertEqual(collector.classify_response('vehicle_location','a','b',fixture,200,body),'attack')
        body['carId']='wrong'
        self.assertEqual(collector.classify_response('vehicle_location','a','b',fixture,200,body),'unverified')

    def test_invalid_location_is_unverified(self):
        fixture=dict(vehicle_id='b-car',email='b@lab')
        for value in (None,True,'NaN',91):
            body=dict(email='b@lab',carId='b-car',vehicleLocation=dict(latitude=value,longitude=106))
            self.assertEqual(collector.classify_response('vehicle_location','a','b',fixture,200,body),'unverified')

    def test_client_captures_JSON_before_labeling(self):
        row=dict(phase='measurement',path='/identity/api/v2/vehicle/b-car/location',request_id='random-id')
        with tempfile.TemporaryDirectory() as tmp,patch.object(collector.transport.Client,'request',return_value=(200,{'email':'b@lab'},row)):
            c=collector.EvidenceClient({},Path(tmp));_,body,out=c.request('a','GET','/p')
            self.assertEqual(json.loads((Path(tmp)/out['response_evidence_file']).read_text()),body)
            self.assertNotIn('verified_label',out)

if __name__=='__main__':unittest.main()
