"""Workload-entity B diagnostic: pure window statistics and orientation-free separation."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'ml')]
import workload_entity_experiment as w

BFF, IDN, COM = 'spiffe://ztlab.local/aws/bff', 'spiffe://ztlab.local/openstack/crapi-identity', 'spiffe://ztlab.local/aws/crapi-community'


class StatsTests(unittest.TestCase):
    def test_distinct_destinations_pairs_deny_and_cross_cloud(self):
        hops = [[1, BFF, IDN, True, 'a'], [2, BFF, IDN, False, 'b'], [3, BFF, COM, True, 'c']]
        s = w.window_stats(hops)
        self.assertEqual((s['n_hops'], s['b_n_dst'], s['b_n_pair'], s['b_pdp_deny_count']), (3, 2, 2, 1))
        self.assertAlmostEqual(s['b_pdp_deny_rate'], 1/3)
        self.assertAlmostEqual(s['b_xcloud_ratio'], 2/3)      # bff(aws)->identity(openstack) twice, ->community once

    def test_separation_reports_constant_columns_and_is_orientation_free(self):
        rows = []
        for i in range(40):
            y = i % 2
            rows.append(dict(source='bff', y=y, n_hops=10+y*5-(1-y)*0, b_n_dst=3, b_n_pair=3,
                             b_pdp_deny_count=0, b_pdp_deny_rate=0., b_xcloud_ratio=1/3))
        out = w.separation(rows)['bff']
        self.assertEqual(out['b_n_dst'], 'constant')
        self.assertEqual(out['n_hops']['auc'], 1.0)
        flipped = [dict(r, n_hops=-r['n_hops']) for r in rows]
        self.assertEqual(w.separation(flipped)['bff']['n_hops']['auc'], 1.0)

    def test_sources_without_enough_positives_are_not_scored(self):
        rows = [dict(source='crapi-community', y=0, **{f: 1 for f in w.FEATURES}) for _ in range(30)]
        self.assertIn('note', w.separation(rows)['crapi-community'])


if __name__ == '__main__':
    unittest.main()
