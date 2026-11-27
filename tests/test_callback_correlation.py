"""Workshop callback attribution: content + interval join, never timestamp guessing."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'ml')]
import callback_correlation as cc
import request_origin_labels as labels
import matched_bola_v2 as transport
import thesis_collection_v4 as v4

API = 'http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report'


def payload(vin, nonce, **extra):
    base = dict(mechanic_code='TRAC_JHN', vin=vin, problem_details='Kiem tra bao duong dinh ky ' + nonce,
                mechanic_api=API, repeat_request_if_failed=False, number_of_repeats=1)
    base.update(extra)
    return base


def parent(rid, entity, vin, nonce, start, end, phase='setup', **extra):
    return dict(request_id=rid, entity=entity, method='POST', path=cc.CREATE_PATH, http_code=200, curl_exit=0,
                phase=phase, start=start, end=end, verified_label='excluded_setup', creation_payload=payload(vin, nonce, **extra))


def callback(rid, entity, p, ts, stream='envoy', **override):
    query = urlencode({k: v for k, v in p['creation_payload'].items()})
    event = dict(ts=ts, stream=stream, entity=entity, req_id=rid, method='GET',
                 path=cc.CALLBACK_PATH + '?' + query, code='200')
    event.update(override)
    return event


class JoinTests(unittest.TestCase):
    def test_real_probe_shaped_callback_is_attributed(self):
        # Shape taken from results/callback-fix-20261116/workflow-probe (parent 729.27-733.95, callback 731.91).
        p = parent('P1', 'victim01', '5000R80336179AWN1', 'n1', 729.27, 733.95)
        p['creation_payload'].pop('problem_details')
        p['creation_payload']['problem_details'] = 'Kiem tra bao duong dinh ky'
        row, status = cc.Correlator([p]).resolve(callback('C1', 'victim01', p, 731.909))
        self.assertEqual((row['request_id'], status), ('P1', 'verified'))

    def test_proximity_alone_never_attributes(self):
        p = parent('P1', 'victim01', 'VIN1', 'n1', 100, 104)
        c = cc.Correlator([p])
        other_vin = parent('X', 'victim01', 'VIN2', 'n1', 0, 1)
        self.assertEqual(c.resolve(callback('C', 'victim01', other_vin, 102))[1], 'unmatched')   # same time, other content
        self.assertEqual(c.resolve(callback('C', 'victim02', p, 102))[1], 'unmatched')           # other entity
        self.assertEqual(c.resolve(callback('C', 'victim01', p, 130))[1], 'unmatched')           # outside interval
        self.assertEqual(c.resolve(callback('C', 'victim01', p, 106.5))[1], 'unmatched')         # beyond clock tolerance
        self.assertEqual(c.resolve(callback('C', 'victim01', p, 105.5))[1], 'verified')          # inside tolerance

    def test_changed_extra_or_repeated_parameters_are_not_attributed(self):
        p = parent('P1', 'victim01', 'VIN1', 'n1', 100, 104)
        c = cc.Correlator([p])
        tampered = callback('C', 'victim01', p, 102)
        tampered['path'] += '&role=admin'
        self.assertEqual(c.resolve(tampered)[1], 'unmatched')
        repeated = callback('C', 'victim01', p, 102)
        repeated['path'] += '&vin=VIN1'
        self.assertEqual(c.resolve(repeated)[1], 'unmatched')
        self.assertIsNone(cc.callback_params('/workshop/api/mechanic/receive_report_extra?a=1'))
        self.assertEqual(c.resolve(dict(repeated, path='/workshop/api/mechanic/receive_report_extra?a=1'))[1], 'not_callback')
        self.assertTrue(any('without a verified' in x for x in cc.audit([p], [repeated])['problems']))
        self.assertEqual(c.resolve(dict(callback('C', 'victim01', p, 102), method='POST'))[1], 'not_callback')

    def test_identical_payloads_resolve_by_interval_and_overlap_is_ambiguous(self):
        a = parent('A', 'victim01', 'VIN1', 'same', 100, 104)
        b = parent('B', 'victim01', 'VIN1', 'same', 110, 114)
        c = cc.Correlator([a, b])
        self.assertEqual(c.resolve(callback('C1', 'victim01', a, 102))[0]['request_id'], 'A')
        self.assertEqual(c.resolve(callback('C2', 'victim01', b, 112))[0]['request_id'], 'B')
        overlapping = parent('O', 'victim01', 'VIN1', 'same', 101, 105)
        self.assertEqual(cc.Correlator([a, overlapping]).resolve(callback('C', 'victim01', a, 102))[1], 'ambiguous')

    def test_failed_or_untransported_creations_are_not_parents(self):
        p = parent('P', 'victim01', 'VIN1', 'n', 100, 104)
        for key, value in (('http_code', 403), ('curl_exit', 7)):
            self.assertEqual(cc.Correlator([dict(p, **{key: value})]).resolve(callback('C', 'victim01', p, 102))[1], 'unmatched')


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.a = parent('A', 'victim01', 'VIN1', 'a', 100, 104)
        self.b = parent('B', 'victim02', 'VIN2', 'b', 200, 204)

    def events(self):
        return [callback('CA', 'victim01', self.a, 102), callback('CA', 'victim01', self.a, 102.002, stream='opa'),
                callback('CB', 'victim02', self.b, 202)]

    def test_complete_one_to_one_mapping_passes(self):
        result = cc.audit([self.a, self.b], self.events())
        self.assertTrue(result['passed'], result['problems'])
        self.assertEqual(result['parent_of'], {'CA': 'A', 'CB': 'B'})

    def test_missing_unmatched_and_duplicate_callbacks_fail(self):
        self.assertFalse(cc.audit([self.a, self.b], self.events()[:2])['passed'])            # B has no callback
        stray = callback('ZZ', 'victim01', self.b, 150)
        result = cc.audit([self.a, self.b], self.events() + [stray])
        self.assertFalse(result['passed']); self.assertEqual(result['unmatched'], ['ZZ'])
        twice = self.events() + [callback('CA2', 'victim01', self.a, 103)]
        self.assertTrue(any('more callbacks' in p for p in cc.audit([self.a, self.b], twice)['problems']))
        retry = parent('R', 'victim03', 'VIN3', 'r', 300, 310, repeat_request_if_failed=True)
        retry['creation_payload']['number_of_repeats'] = 1
        events = [callback('R1', 'victim03', retry, 301), callback('R2', 'victim03', retry, 305)]
        self.assertTrue(cc.audit([retry], events)['passed'])

    def test_callback_without_request_id_fails(self):
        result = cc.audit([self.a], [callback(None, 'victim01', self.a, 102)])
        self.assertFalse(result['passed'])

    def test_conflicting_observations_of_one_callback_id_fail(self):
        for conflicting in (callback('CA','victim02',self.b,202),
                            callback('CA','victim01',self.b,103)):
            with self.subTest(event=conflicting):
                result=cc.audit([self.a,self.b],self.events()+[conflicting])
                self.assertFalse(result['passed'])
                self.assertNotIn('CA',result['parent_of'])

    def test_invalid_clock_tolerance_is_rejected(self):
        for tolerance in (float('inf'),float('nan'),-1,True):
            with self.subTest(tolerance=tolerance):
                with self.assertRaises(ValueError):cc.Correlator([self.a],tolerance)

    def test_invalid_parent_interval_never_establishes_a_join(self):
        for start,end in ((float('-inf'),104),(100,float('inf')),(True,104),(104,100)):
            p=dict(self.a,start=start,end=end)
            self.assertEqual(cc.Correlator([p]).resolve(callback('C','victim01',p,102))[1],'unmatched')


class LabelerTests(unittest.TestCase):
    def rows(self):
        setup = parent('A', 'victim01', 'VIN1', 'a', 100, 104)
        warm = dict(parent('W', 'victim02', 'VIN2', 'w', 100, 104, phase='warmup'), verified_label='benign')
        return [setup, warm]

    def test_verified_child_of_setup_is_excluded_for_a_known_reason(self):
        rows = self.rows(); l = labels.RequestLabels(rows)
        event = callback('C', 'victim01', rows[0], 102)
        self.assertEqual(l.label('victim01', 0, 300, [event, dict(event, req_id='A', path=cc.CREATE_PATH, method='POST')], None)[0], 'attack_idle')
        self.assertEqual(l.reasons['verified_child_callback'], 1)
        self.assertNotIn('callback_unmatched', l.reasons)

    def test_verified_child_of_benign_background_does_not_drop_the_benign_window(self):
        rows = self.rows(); l = labels.RequestLabels(rows)
        events = [dict(callback('C', 'victim02', rows[1], 102), req_id='W-child'),
                  dict(stream='envoy', entity='victim02', req_id='W', method='POST', path=cc.CREATE_PATH, ts=100)]
        self.assertEqual(l.label('victim02', 0, 300, events, None)[0], 'benign')

    def test_unlinked_callback_stays_unknown_and_is_counted_separately(self):
        rows = self.rows(); l = labels.RequestLabels(rows)
        stray = callback('Z', 'victim02', rows[0], 500)
        stray['entity'] = 'victim02'
        self.assertEqual(l.label('victim02', 0, 300, [stray], None)[0], 'attack_idle')
        self.assertEqual(l.reasons['callback_unmatched'], 1)

    def test_attack_window_keeps_positive_but_reports_contaminating_context(self):
        rows = self.rows()
        attack = dict(request_id='M', entity='victim03', method='GET', path='/workshop/api/mechanic/mechanic_report?report_id=1',
                      phase='measurement', origin_label='attack', verified_label='attack', label_contract='request-origin-v4',
                      episode_id='e1', variant_group='train:burst', start=1, end=2)
        l = labels.RequestLabels(rows + [attack])
        stray = dict(stream='envoy', entity='victim03', req_id='unknown', method='GET', path='/x', ts=3)
        measured = dict(stream='envoy', entity='victim03', req_id='M', method='GET', path=attack['path'], ts=1.5)
        self.assertEqual(l.label('victim03', 0, 300, [measured, stray], None)[0], 'attack')
        self.assertEqual(l.reasons['attack_window_with_unknown_context'], 1)


class CollectorTokenTests(unittest.TestCase):
    def test_every_creation_gets_a_distinct_token_and_other_requests_are_untouched(self):
        sent = []
        def fake(self, user, method, path, payload=None, phase='setup', **metadata):
            sent.append((path, payload))
            return 200, {'id': 1}, dict(request_id='r%d' % len(sent), path=path, entity=user, phase=phase)
        with tempfile.TemporaryDirectory() as tmp, patch.object(transport.Client, 'request', fake):
            client = v4.Client({}, Path(tmp))
            base = dict(mechanic_code='M', vin='V', problem_details='Kiem tra', mechanic_api=API)
            first = client.request('victim01', 'POST', cc.CREATE_PATH, base)[2]['creation_payload']
            second = client.request('victim01', 'POST', cc.CREATE_PATH, base)[2]['creation_payload']
            client.request('victim01', 'GET', '/identity/api/v2/vehicle/vehicles')
        self.assertNotEqual(first['problem_details'], second['problem_details'])
        self.assertTrue(first['problem_details'].startswith('Kiem tra #'))
        self.assertEqual(base['problem_details'], 'Kiem tra')          # caller payload not mutated
        self.assertEqual(sent[2], ('/identity/api/v2/vehicle/vehicles', None))


class BuilderIntegrationTests(unittest.TestCase):
    def build(self, events):
        import features as entry
        p = parent('A', 'victim01', 'VIN1', 'a', 100, 104)
        def fake_build(raw, requests, out):
            out.mkdir()
            return {}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); requests = root/'requests.jsonl'; requests.write_text(json.dumps(p)+'\n')
            (root/'plan.json').write_text('[]'); (root/'protocol.json').write_text('{"version": 4}')
            with patch('thesis_collection_v4.replay'), patch.object(entry.collection_quality, 'validate', return_value=dict(passed=True, problems=[])), \
                 patch.object(entry.matched, 'build_dataset', fake_build), patch.object(entry.ab, 'read_cache', return_value=events):
                try:
                    return entry.build(root/'raw-chunk', requests, root/'dataset'), root
                finally:
                    self.saved = (root/'dataset'/'callback-correlation.json').exists()

    def test_v4_build_records_the_join_and_refuses_unattributed_callbacks(self):
        p = parent('A', 'victim01', 'VIN1', 'a', 100, 104)
        result, _ = self.build([callback('C', 'victim01', p, 102)])
        self.assertEqual(result['callback_correlation']['verified_callbacks'], 1)
        self.assertTrue(self.saved)
        with self.assertRaisesRegex(ValueError, 'Callback correlation failed'):
            self.build([])                      # creation succeeded but no callback was exported
        self.assertTrue(self.saved)             # evidence of the failure is preserved


if __name__ == '__main__':
    unittest.main()
