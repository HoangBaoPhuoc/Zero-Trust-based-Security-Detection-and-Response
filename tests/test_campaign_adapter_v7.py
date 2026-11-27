import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_adapter_v7 as a
import test_campaign_adapter_v5 as base


class Interleave(unittest.TestCase):
    def test_attack_reads_alternate_with_own_reads(self):
        base.a, base.c = a, a.plan_mod          # reuse the v5 fakes against the v7 module
        r, clock = base.runner(); t0 = clock.now()
        res = r.run(base.unit(variant='holdout:interleave'))
        calls = [x for x in r.client.calls if x[1] == 'GET' and '/vehicle/' in x[2]]
        kinds = ['attack' if x[2] == '/identity/api/v2/vehicle/victim02-id/location' else 'own' for x in calls]
        self.assertEqual(kinds, ['attack', 'own', 'attack', 'own', 'attack', 'own', 'attack'])
        own = [x for x in calls if x[2] == '/identity/api/v2/vehicle/victim01-id/location']
        self.assertTrue(all(x[0] == 'victim01' and x[3] == 'setup' for x in own))
        labels = [x['verified_label'] for x in r.client.recorded if x['phase'] != 'measurement' or True]
        self.assertEqual(labels.count('benign_interleaved'), 3)
        self.assertEqual(labels.count('attack'), 4)
        self.assertGreaterEqual(clock.now() - t0, 360 + 6 * a.INTERLEAVE_GAP)
        self.assertTrue(res['qa_passed'])

    def test_burst_still_has_no_own_reads(self):
        base.a, base.c = a, a.plan_mod
        r, _ = base.runner()
        r.run(base.unit(variant='train:burst'))
        self.assertFalse(any(x[2].endswith('victim01-id/location') for x in r.client.calls))


if __name__ == '__main__':
    unittest.main()
