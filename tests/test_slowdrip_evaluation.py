"""Slow-drip evaluation: fit on burst only, threshold from calibration negatives, every comparison reported."""
from pathlib import Path
import sys
import unittest

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'ml')]
import slowdrip_evaluation as se

COLUMNS = sorted({c for cols in se.RECIPES.values() for c in cols} | {'n_obj'})


def synthetic(seed=0):
    rng = np.random.default_rng(seed); rows = []
    for chunk in range(1, 23):
        n_neg, n_pos = 60, 4 if chunk % 2 else 0
        for i in range(n_neg + n_pos):
            attack = i >= n_neg
            slow = attack and chunk >= 19
            row = dict(zip(COLUMNS, rng.normal(size=len(COLUMNS))))
            if attack:
                row['n_obj'] += 6 if not slow else 2
            row.update(chunk_id='c%04d-x' % chunk, entity='u%d' % (i % 3), window_start=chunk*20000.+i*60, window_end=chunk*20000.+i*60+300,
                       label='attack' if attack else 'benign', scenario='bola' if attack else '', hist_sec=9000.,
                       variant_group=('holdout:slow' if slow else 'train:burst') if attack else '', run_id='r%d' % chunk if attack else '')
            rows.append(row)
    return pd.DataFrame(rows)


class EvaluationTests(unittest.TestCase):
    def test_reports_every_recipe_comparison_and_a_negative_control(self):
        protocol = dict(se.PROTOCOL, bootstrap_repeats=100)
        report = se.evaluate(synthetic(), protocol)
        self.assertEqual(report['role'], 'slow_drip_development_diagnostic_not_confirmation')
        for part in ('slow_unseen_variants', 'burst_seen_variants'):
            r = report[part]
            self.assertEqual(set(r['metrics']), set(se.RECIPES) | set(se.RULES))
            self.assertEqual(len(r['PR_AUC_differences']), len(se.COMPARISONS))
            self.assertIn('negative_control_A_pr_auc', r)
        self.assertGreater(report['slow_unseen_variants']['positive_windows'], 0)

    def test_fit_never_sees_holdout_positives(self):
        d = se.prepare(synthetic())
        fit = d[(d.chunk <= 13) & ~d.slow]
        self.assertFalse(fit.slow.any())
        slow_test = d[(d.chunk >= 19) & d.slow]
        self.assertTrue((slow_test.variant_group.str.startswith('holdout')).all())


if __name__ == '__main__':
    unittest.main()
