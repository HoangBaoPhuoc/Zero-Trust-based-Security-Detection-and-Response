import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ml'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'services/bff'))
import zt_events_v7 as ev

VEH = '081a167d-c682-4068-af23-4c6356449287'
BFF, DST = 'spiffe://ztlab.local/aws/bff', 'spiffe://ztlab.local/openstack/crapi-identity'


def rec(rid, verdict, path=None, src=BFF, user_header=None):
    headers = {'x-request-id': rid}
    if user_header:
        headers['x-test-user'] = user_header
    result = {'allowed': True, 'object_kind': 'vehicle', 'object_verdict': verdict, 'object_shadow_deny': verdict == 'foreign'}
    body = {'result': result, 'input': {'attributes': {'source': {'principal': src}, 'destination': {'principal': DST},
            'request': {'http': {'path': path or f'/identity/api/v2/vehicle/{VEH}/location', 'headers': headers}}}}}
    return body


class Events(unittest.TestCase):
    def test_extracts_user_object_verdict_and_spiffe(self):
        out, stats = ev.events_from_records([(10.0, rec('r1', 'foreign'))], {}, {'r1': 'victim05'})
        self.assertEqual(out, [dict(user='victim05', ts=10.0, kind='vehicle', obj=VEH, verdict='foreign', src=BFF, dst=DST)])

    def test_most_informative_hop_wins(self):
        records = [(10.0, rec('r1', 'unknown')), (11.0, rec('r1', 'foreign'))]
        out, _ = ev.events_from_records(records, {}, {'r1': 'victim05'})
        self.assertEqual([e['verdict'] for e in out], ['foreign'])

    def test_unattributed_and_non_object_are_dropped(self):
        records = [(10.0, rec('r1', 'owner')), (11.0, rec('r2', 'owner', path='/identity/health_check'))]
        out, stats = ev.events_from_records(records, {}, {'r2': 'victim05'})     # r1 has no user, r2 has no object
        self.assertEqual(out, [])
        self.assertEqual(stats['unattributed_or_no_object'], 2)

    def test_plain_boolean_results_are_ignored(self):
        body = {'result': True, 'input': {'attributes': {'request': {'http': {'path': '/x', 'headers': {}}}}}}
        self.assertEqual(ev.events_from_records([(1.0, body)], {}, {})[0], [])


if __name__ == '__main__':
    unittest.main()
