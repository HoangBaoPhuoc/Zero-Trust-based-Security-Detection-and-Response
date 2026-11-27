import sys, unittest
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import campaign_plan_v5 as c
import confirmation_plan as cp

START = 1_800_000_000


class Plan(unittest.TestCase):
    def setUp(self):
        self.p, self.victims = c.plan(START)

    def test_validates_against_frozen_contract(self):
        s = cp.validate(self.p)
        self.assertEqual(s['planned_bola_units'], 132)
        self.assertGreaterEqual(s['planned_background_hours'], 150)

    def test_every_ordered_pair_exactly_once(self):
        pairs = [u['pair_id'] for u in self.p['attack_units']]
        self.assertEqual(len(set(pairs)), 132)
        self.assertTrue(all(a != b for a, b in (x.split('->') for x in pairs)))
        self.assertEqual(Counter(self.victims.values()), Counter({a: 11 for a in c.ACTORS}))

    def test_attackers_balanced_and_spaced(self):
        by = Counter(u['actor'] for u in self.p['attack_units'])
        self.assertEqual(set(by.values()), {11})
        for a in c.ACTORS:
            us = sorted((u for u in self.p['attack_units'] if u['actor'] == a), key=lambda u: u['start'])
            self.assertTrue(all(y['start'] - x['end'] >= 7500 for x, y in zip(us, us[1:])))

    def test_units_do_not_overlap_in_time(self):
        us = sorted(self.p['attack_units'], key=lambda u: u['start'])
        self.assertTrue(all(y['start'] >= x['end'] for x, y in zip(us, us[1:])))

    def test_variants_and_blocks_follow_the_time_split(self):
        g = Counter(u['variant_group'] for u in self.p['attack_units'])
        self.assertEqual(g, Counter({'train:burst': 72, 'holdout:slow': 60}))
        blocks = {}
        for u in self.p['attack_units']:
            blocks.setdefault(c.split_of(u['unit_id'], self.p['attack_units']), []).append(u)
        self.assertEqual({k: len(v) for k, v in blocks.items()},
                         {'fit': 48, 'calibration': 12, 'test_seen': 12, 'test_unseen': 60})
        self.assertTrue(all(u['variant_group'] == 'train:burst' for k in ('fit', 'calibration', 'test_seen') for u in blocks[k]))
        self.assertTrue(all(u['variant_group'] == 'holdout:slow' for u in blocks['test_unseen']))
        order = ['fit', 'calibration', 'test_seen', 'test_unseen']
        for first, second in zip(order, order[1:]):          # buffer between blocks covers the 7500 s history window
            gap = min(u['start'] for u in blocks[second]) - max(u['end'] for u in blocks[first])
            self.assertGreaterEqual(gap, 7500)
        w = Counter(u['workflow'] for u in self.p['attack_units'])
        self.assertGreaterEqual(min(w.values()), 60)

    def test_measurement_windows_cover_each_unit_and_stay_inside_its_slot(self):
        w = c.measurement_windows(self.p['attack_units'])
        self.assertEqual(len(w), 132)
        for win, u in zip(w, self.p['attack_units']):
            self.assertEqual(win['actor'], u['actor'])
            self.assertEqual(win['start'], u['start'])
            self.assertLessEqual(win['end'], u['end'])        # never longer than the unit slot

    def test_deterministic(self):
        self.assertEqual(c.plan(START)[0], c.plan(START)[0])
        a, b = c.plan(START)[0], c.plan(START + 5)[0]
        self.assertEqual([u['unit_id'] for u in a['attack_units']], [u['unit_id'] for u in b['attack_units']])
        self.assertEqual([u['pair_id'] for u in a['attack_units']], [u['pair_id'] for u in b['attack_units']])
        self.assertTrue(all(y['start'] - x['start'] == 5 for x, y in zip(a['attack_units'], b['attack_units'])))


if __name__ == '__main__':
    unittest.main()
