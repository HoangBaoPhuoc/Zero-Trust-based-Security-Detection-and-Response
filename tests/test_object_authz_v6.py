"""v6: object verdict computed by the PDP and read from the decision-log result; owners sync is deterministic."""
import base64
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'ml'), str(ROOT/'v6'/'bff')]
import object_authz_features_v6 as v6
import owners_sync
import reexport_identity_v6 as rx


def stub(user):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
    return '%s.%s.x' % (part({'alg': 'none'}), part({'preferred_username': user}))


def record(ts, rid, user, result, with_token=True):
    headers = {'x-request-id': rid}
    if with_token:
        headers['x-access-token'] = stub(user)
    body = dict(input=dict(attributes=dict(request=dict(http=dict(headers=headers, method='GET', path='/p')))), result=result)
    return json.dumps(dict(ts_ns=str(int(ts*1e9)), labels={}, line=json.dumps(body)))


def raw_dir(root, lines):
    folder = Path(root)/'raw'; folder.mkdir()
    with gzip.open(folder/'opa.jsonl.gz', 'wt') as f:
        f.write('\n'.join(lines)+'\n')
    return folder


def obj(verdict, kind='vehicle', allowed=True):
    return dict(allowed=allowed, object_kind=kind, object_verdict=verdict, object_shadow_deny=verdict == 'foreign')


class FlattenTests(unittest.TestCase):
    def test_object_result_becomes_boolean_plus_side_field(self):
        body = v6.flatten_decision({'result': obj('foreign', allowed=False)})
        self.assertIs(body['result'], False)
        self.assertEqual(body[v6.FIELD]['object_verdict'], 'foreign')
        self.assertNotIn('allowed', body[v6.FIELD])

    def test_boolean_results_and_unrelated_dicts_are_untouched(self):
        self.assertEqual(v6.flatten_decision({'result': True}), {'result': True})
        self.assertEqual(v6.flatten_decision({'result': {'x': 1}}), {'result': {'x': 1}})

    def test_reexport_scrub_flattens_nested_records_and_keeps_the_user_but_no_token(self):
        raw = {'result': obj('owner'), 'input': {'attributes': {'request': {'http': {'headers': {
            'x-access-token': 'a.' + stub('victim03').split('.')[1] + '.SECRET', 'x-request-id': 'r1'}}}}}}
        out = rx.scrub_v6(raw)
        self.assertIs(out['result'], True)
        self.assertEqual(out[v6.FIELD]['object_verdict'], 'owner')
        self.assertNotIn('SECRET', json.dumps(out))
        self.assertEqual(rx.base.fv.jwt_user(out['input']['attributes']['request']['http']['headers']['x-access-token']), 'victim03')


class ParseTests(unittest.TestCase):
    def test_only_well_formed_object_results_parse(self):
        self.assertEqual(v6.parse_object_result(obj('foreign', 'report')), ('report', 'foreign'))
        self.assertIsNone(v6.parse_object_result(dict(object_kind='none', object_verdict='none')))
        self.assertIsNone(v6.parse_object_result(dict(object_kind='vehicle', object_verdict='maybe')))
        self.assertIsNone(v6.parse_object_result(None))


class ExtractionTests(unittest.TestCase):
    def flat(self, ts, rid, user, verdict, with_token=True, kind='vehicle'):
        body = dict(input=dict(attributes=dict(request=dict(http=dict(
            headers={'x-request-id': rid, **({'x-access-token': stub(user)} if with_token else {})}, method='GET', path='/p')))),
            result=True)
        body[v6.FIELD] = {k: v for k, v in obj(verdict, kind).items() if k != 'allowed'}
        return json.dumps(dict(ts_ns=str(int(ts*1e9)), labels={}, line=json.dumps(body)))

    def test_one_event_per_request_and_the_informative_hop_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = raw_dir(tmp, [
                self.flat(100, 'r1', 'a', 'unknown', with_token=False),   # edge hop: no verified caller
                self.flat(101, 'r1', 'a', 'foreign'),                      # bff hop: PDP knows
                self.flat(102, 'r1', 'a', 'foreign'),                      # same request again
                self.flat(103, 'r2', 'a', 'owner'),
            ])
            events, stats = v6.attribute_events(raw)
        self.assertEqual([(u, k, v) for u, _, k, v in events], [('a', 'vehicle', 'foreign'), ('a', 'vehicle', 'owner')])
        self.assertEqual(stats['requests'], 2)

    def test_a_forged_client_header_is_irrelevant_because_only_the_pdp_result_is_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            line = json.loads(self.flat(100, 'r1', 'a', 'foreign'))
            body = json.loads(line['line'])
            body['input']['attributes']['request']['http']['headers']['x-object-authz'] = 'vehicle:owner'
            line['line'] = json.dumps(body)
            events, _ = v6.attribute_events(raw_dir(tmp, [json.dumps(line)]))
        self.assertEqual(events[0][3], 'foreign')

    def test_missing_pdp_v6_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'No object_verdict'):
                v6.attribute_events(raw_dir(tmp, [record(1, 'r', 'a', True)]))


class OwnersSyncTests(unittest.TestCase):
    def test_build_is_normalised_sorted_and_skips_garbage(self):
        doc = owners_sync.build_owners([
            ('objgrant:vehicle:081A167D-C682-4068-AF23-4C6356449287', {'Victim12'}),
            ('objgrant:report:7', {'victim01', 'victim01', 'Victim02'}),
            ('objgrant:report:', {'x'}), ('objgrant:other:1', {'x'}), ('unrelated', {'x'}), ('objgrant:report:9', set()),
        ])
        self.assertEqual(doc, {'zta_owners': {'vehicle': {'081a167d-c682-4068-af23-4c6356449287': ['victim12']},
                                              'report': {'7': ['victim01', 'victim02']}}})

    def test_empty_input_still_yields_a_valid_document(self):
        self.assertEqual(owners_sync.build_owners([]), {'zta_owners': {}})

    def test_atomic_write_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)/'data.json'
            owners_sync.write_atomic(target, {'zta_owners': {'vehicle': {'a': ['u']}}})
            self.assertEqual(json.loads(target.read_text()), {'zta_owners': {'vehicle': {'a': ['u']}}})


if __name__ == '__main__':
    unittest.main()
