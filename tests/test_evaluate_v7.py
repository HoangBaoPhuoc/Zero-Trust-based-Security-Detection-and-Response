import sys
import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ml'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'services/bff'))
import evaluate_v7 as ev
import recipes_v7 as rc


def synthetic(directory, informative_zt=True, seed=1):
    """Prepared tables with the real column names. Attack windows look like benign ones in HTTP columns."""
    rng = np.random.default_rng(seed)
    cols = sorted(set(rc.RECIPES['B']) | set(rc.RECIPES['A_strong']))
    t = 1_800_000_000
    for pi, name in enumerate(ev.PARTS):
        rows = []
        for i in range(600):
            attack = int(i % 10 == 0)
            row = {c: float(rng.normal(0, 1)) for c in cols}
            row.update(n_req=float(rng.integers(5, 20)), pct_4xx=float(rng.random() * .1), n_obj=float(rng.integers(0, 5)))
            if informative_zt and attack:
                row.update(oa_foreign_rate=1.0, oa_n_foreign=3.0, zt_scope_deviation_rate=1.0)
            elif informative_zt:
                row.update(oa_foreign_rate=0.0, oa_n_foreign=0.0, zt_scope_deviation_rate=float(rng.random() < .05))
            # else: ZT columns keep the SAME random distribution for both classes (no signal)
            variant = ''
            if attack:
                variant = 'train:burst' if name in ('fit', 'calibration', 'test_seen') else ('holdout:slow' if i % 20 else 'holdout:interleave')
            start = t + pi * 400000 + i * 60
            row.update(entity='victim%02d' % (i % 12 + 1), window_start=start, window_end=start + 300, label='attack' if attack else 'benign',
                       scenario='bola' if attack else 'load', variant_group=variant, run_id='U%d_%d' % (pi, i) if attack else '',
                       pair_id='P%d_%d' % (pi, i) if attack else '', hist_sec=7200.0, qa_n_http=10)
            rows.append(row)
        pd.DataFrame(rows).to_csv(Path(directory)/f'prepared_{name}.csv.gz', index=False)


class Evaluate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = dict(ev.PROTOCOL); ev.PROTOCOL['bootstrap_repeats'] = 150

    @classmethod
    def tearDownClass(cls):
        ev.PROTOCOL.update(cls.saved)

    def run_eval(self, informative):
        d = tempfile.mkdtemp(); synthetic(d, informative)
        return ev.run(d, Path(tempfile.mkdtemp())/'out')

    def test_end_to_end_zt_signal_beats_http_only_and_rule(self):
        rep = self.run_eval(True)
        res = rep['results']['test_all']['metrics']
        self.assertGreater(res['B']['pr_auc'], res['A']['pr_auc'] + .3)
        self.assertGreater(res['B']['pr_auc'], res['Rule (primary)']['pr_auc'] + .3)
        self.assertGreater(rep['results']['test_all']['H1_B_minus_A_PRAUC']['CI95'][0], 0)

    def test_no_zt_signal_means_no_claim(self):
        rep = self.run_eval(False)
        h1 = rep['results']['test_all']['H1_B_minus_A_PRAUC']
        lo = h1['CI95'][0] if h1['CI95'] else None
        self.assertTrue(lo is None or lo <= 0.05)     # B must not look better than A when ZT columns carry nothing

    def test_variants_reported_separately_and_rules_are_calibrated_on_negatives(self):
        rep = self.run_eval(True)
        self.assertIn('test_unseen_slow', rep['results']); self.assertIn('test_unseen_interleave', rep['results'])
        self.assertIn(rep['primary_rule'], ev.RULES)
        for name, m in rep['results']['test_all']['metrics'].items():
            self.assertLessEqual(m['fpr'], .1, name)      # threshold from calibration negatives keeps FPR near target

    def test_refuses_existing_output(self):
        d = tempfile.mkdtemp(); synthetic(d)
        with self.assertRaises(SystemExit):
            ev.run(d, tempfile.mkdtemp())


if __name__ == '__main__':
    unittest.main()
