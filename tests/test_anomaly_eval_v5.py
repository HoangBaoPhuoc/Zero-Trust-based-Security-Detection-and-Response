import sys
import unittest
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import anomaly_eval_v5 as an  # noqa: E402
from test_regime3_evaluate_smoke import block  # noqa: E402

PROTOCOL = dict(minimum_history_seconds=7200, buffer_seconds=7500, seed=11, target_fpr=0.01,
                bootstrap_block_seconds=3600, bootstrap_repeats=50)


def frames(seed=3):
    rng = np.random.default_rng(seed)
    fit = block(rng, 0, 400, 'F', 'train:burst', 40, 'c1')
    cal = block(rng, 0 + 400 * 60 + 20000, 300, 'C', 'train:burst', 12, 'c2')
    test = block(rng, 0 + 400 * 60 + 20000 + 300 * 60 + 20000, 400, 'T', 'holdout:slow', 40, 'c3')
    return fit, cal, test


class Unsupervised(unittest.TestCase):
    def test_runs_end_to_end_and_reports_the_rule_beside_the_model(self):
        res = an.evaluate(*frames(), PROTOCOL, recipes={k: v for k, v in an.RECIPES.items() if k in ('A', 'A+PM')})
        self.assertIn('A+PM', res['metrics'])
        self.assertIn('rule_pm_other_prior', res['metrics'])
        self.assertGreater(res['fit_attack_windows_ignored'], 0)
        self.assertGreater(res['metrics']['A+PM']['pr_auc'], res['metrics']['A']['pr_auc'] - 0.05)

    def test_attack_rows_in_fit_never_influence_the_model(self):
        fit, cal, test = frames()
        cols = an.RECIPES['A+PM']
        base = an.evaluate(fit, cal, test, PROTOCOL, recipes={'A+PM': cols})
        changed = fit.copy()
        atk = changed.label.eq('attack')
        changed.loc[atk, cols] = changed.loc[atk, cols].astype(float) * 50 + 7      # wreck every attack row in fit
        again = an.evaluate(changed, cal, test, PROTOCOL, recipes={'A+PM': cols})
        self.assertEqual(base['metrics']['A+PM'], again['metrics']['A+PM'])

    def test_missing_values_are_filled_with_the_same_constant_everywhere(self):
        fit, cal, test = frames()
        for f in (fit, cal, test):
            f.loc[f.index[::7], 'pm_max_other_users'] = np.nan
        res = an.evaluate(fit, cal, test, PROTOCOL, recipes={'A+PM': an.RECIPES['A+PM']})
        self.assertEqual(res['missing_value_fill'], an.FILL)

    def test_a_partition_out_of_time_order_is_rejected(self):
        fit, cal, test = frames()
        with self.assertRaises(ValueError):
            an.evaluate(cal, fit, test, PROTOCOL, recipes={'A': an.RECIPES['A']})

    def test_missing_recipe_columns_fail_loudly(self):
        fit, cal, test = frames()
        with self.assertRaises(ValueError):
            an.evaluate(fit.drop(columns=['pm_n_obj_other_prior']), cal, test, PROTOCOL, recipes={'A+PM': an.RECIPES['A+PM']})


if __name__ == '__main__':
    unittest.main()
