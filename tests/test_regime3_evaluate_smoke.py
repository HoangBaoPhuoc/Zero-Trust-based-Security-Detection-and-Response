import sys, unittest
from pathlib import Path
import numpy as np
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import bola_experiment as exp
import http_experiment_data as data
import policy_mining_features as pm


def block(rng, t0, n_windows, unit_prefix, variant, n_units, chunk):
    cols = sorted(set(data.RECIPES['A_strong+B']) | set(exp.COVERAGE) | set(pm.PM_COLUMNS))
    rows = []
    for i in range(n_windows):
        end = (t0 // 60) * 60 + 300 + 60 * i      # the pipeline requires the 60-second window grid
        attack = i < n_units * 3
        r = dict.fromkeys(cols, 0.0)
        for c in cols:
            r[c] = float(rng.normal())
        if attack:                                   # synthetic separable signal in PM + one A column
            r['pm_n_obj_other_prior'] = 2.0 + rng.random(); r['pm_frac_obj_other_prior'] = 1.0; r['n_obj_new'] = 2 + rng.random()
        else:
            r['pm_n_obj_other_prior'] = float(rng.random() < .2); r['pm_frac_obj_other_prior'] = 0.2
        r.update(chunk_id=chunk, entity='victim%02d' % (i % 4 + 1), window_start=end - 300, window_end=end,
                 label='attack' if attack else 'benign', scenario='bola' if attack else '',
                 variant_group=variant if attack else '', run_id=(unit_prefix + str(i // 3)) if attack else '',
                 pair_id=(unit_prefix + str(i // 3)) if attack else '', hist_sec=20000.0, qa_n_http=5)
        rows.append(r)
    return pd.DataFrame(rows)


class Regime3(unittest.TestCase):
    def test_evaluate_runs_end_to_end_on_an_unpaired_campaign_layout(self):
        rng = np.random.default_rng(3)
        fit = block(rng, 0, 400, 'F', 'train:burst', 40, 'c1')
        cal = block(rng, 0 + 400 * 60 + 20000, 300, 'C', 'train:burst', 12, 'c2')
        test = block(rng, 0 + 400 * 60 + 20000 + 300 * 60 + 20000, 400, 'T', 'holdout:slow', 40, 'c3')
        res = pm.evaluate(fit, cal, test, dict(minimum_history_seconds=7200, buffer_seconds=7500, seed=11, target_fpr=0.01,
                                              bootstrap_block_seconds=3600, bootstrap_repeats=50))
        self.assertEqual(set(res['metrics']), set(pm.RECIPES) | {pm.RULE})
        self.assertGreater(res['metrics']['A+PM']['pr_auc'], res['metrics']['A']['pr_auc'] - 0.05)
        self.assertIn('A+PM minus rule_pm_other_prior', res['PR_AUC_differences'])
        self.assertGreaterEqual(res['rule_fpr_on_test_negatives'], 0.0)

    def test_partitions_out_of_time_order_are_rejected(self):
        rng = np.random.default_rng(4)
        fit = block(rng, 1_000_000, 100, 'F', 'train:burst', 10, 'c1')
        cal = block(rng, 0, 100, 'C', 'train:burst', 10, 'c2')            # earlier than fit
        test = block(rng, 2_000_000, 100, 'T', 'holdout:slow', 10, 'c3')
        with self.assertRaises(ValueError):
            pm.evaluate(fit, cal, test, dict(minimum_history_seconds=7200, buffer_seconds=7500, seed=1, target_fpr=0.01,
                                            bootstrap_block_seconds=3600, bootstrap_repeats=10))


if __name__ == '__main__':
    unittest.main()
