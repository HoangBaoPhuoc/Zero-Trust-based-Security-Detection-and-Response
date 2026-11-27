import collections
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ml'))
import campaign_plan_v7 as v7
import confirmation_plan as cp


class PlanV7(unittest.TestCase):
    def setUp(self):
        self.plan, self.victims = v7.plan(1800000000)

    def test_pairs_and_variants(self):
        units = self.plan['attack_units']
        self.assertEqual(len(units), 132)
        self.assertEqual(len({u['pair_id'] for u in units}), 132)
        groups = collections.Counter(u['variant_group'] for u in units)
        self.assertEqual(groups, {'train:burst': 72, 'holdout:slow': 36, 'holdout:interleave': 24})

    def test_valid_by_contract_and_fits_window(self):
        cp.validate(self.plan)
        self.assertLessEqual(max(u['end'] for u in self.plan['attack_units']), self.plan['end'])

    def test_deterministic(self):
        self.assertEqual(v7.plan(1800000000)[0], self.plan)

    def test_analysis_split(self):
        split = collections.Counter(v7.split_of(u['unit_id'], self.plan['attack_units']) for u in self.plan['attack_units'])
        self.assertEqual(split['test_unseen'], 60)


if __name__ == '__main__':
    unittest.main()
