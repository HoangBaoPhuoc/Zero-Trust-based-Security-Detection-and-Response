"""B_authz experiment: gains must be attributable, and absent evidence must show no gain."""
from pathlib import Path
import sys
import unittest

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'ml')]
import object_authz_experiment as ex

PROTOCOL = dict(minimum_history_seconds=7200, target_fpr=.05, bootstrap_block_seconds=7500,
                bootstrap_repeats=100, seed=7)


def frame(start, coverage, seed, attacks=40, benign=240):
    rng = np.random.default_rng(seed)
    n = attacks+benign
    columns = sorted({c for cols in ex.RECIPES.values() for c in cols} | {'oa_n_object'})
    data = pd.DataFrame(rng.normal(size=(n, len(columns))), columns=columns)
    data['label'] = ['attack']*attacks + ['benign']*benign
    # Attack windows only slightly separable by HTTP; ownership evidence separates them when known.
    data.loc[:attacks-1, 'n_obj'] += .8
    # Every window has one object request. Attack: foreign when ownership is known, else unknown.
    # Benign: owner when known, else unknown. With coverage 0 the registry is empty: all unknown.
    covered = rng.random(attacks) < coverage
    known_benign = rng.random(benign) < .7*coverage      # no registry evidence => nothing is known either way
    verdict = np.concatenate([np.where(covered, 'foreign', 'unknown'), np.where(known_benign, 'owner', 'unknown')])
    for name in ('foreign', 'owner', 'unknown'):
        data['oa_n_' + name] = (verdict == name).astype(float)
    data['oa_n_object'] = 1.
    data['oa_foreign_rate'] = data.oa_n_foreign
    data['oa_unknown_rate'] = data.oa_n_unknown
    data['entity'] = ['u%d' % (i % 4) for i in range(n)]
    data['window_start'] = start + np.arange(n)*60.*3
    data['window_end'] = data.window_start + 300
    data['hist_sec'] = 9000.; data['qa_n_http'] = 5
    data['variant_group'] = 'train:x'; data['run_id'] = ''
    data['pair_id'] = ''
    # Attack windows carry run/pair ids; each pair has one benign twin (guards require complete pairs).
    for i in range(attacks):
        data.loc[i, ['run_id', 'pair_id']] = ['r%d_%d' % (seed, i), 'p%d_%d' % (seed, i)]
        data.loc[attacks+i, 'pair_id'] = 'p%d_%d' % (seed, i)
    data['chunk_id'] = 'c%d' % seed
    data['scenario'] = np.where(data.label.eq('attack'), 'bola', 'normal')
    for c in ('qa_decision_coverage', 'qa_principal_coverage', 'qa_cloud_coverage'):
        data[c] = 1.
    return data.sample(frac=1, random_state=seed).reset_index(drop=True)


class ExperimentTests(unittest.TestCase):
    def run_with(self, coverage):
        return ex.evaluate(frame(0, coverage, 1), frame(201000, coverage, 2), frame(402000, coverage, 3), PROTOCOL)

    def test_known_ownership_helps_but_the_rule_is_reported_beside_the_model(self):
        r = self.run_with(1.0)
        m = r['metrics']
        self.assertGreater(m['A_strong+B_AUTHZ']['pr_auc'], m['A_strong']['pr_auc'] + .1)
        self.assertIn('rule_oa_foreign', m)
        self.assertGreater(m['rule_oa_foreign']['recall'], .95)             # the rule alone already solves it
        self.assertEqual(r['attack_windows_with_foreign_attribute'], 1.0)
        self.assertEqual(r['negative_windows_with_foreign_attribute'], 0.0)
        self.assertIn('A_strong+B_AUTHZ minus rule_oa_foreign', r['PR_AUC_differences'])

    def test_unknown_evidence_gives_no_gain(self):
        r = self.run_with(0.0)
        m = r['metrics']
        self.assertEqual(r['attack_windows_with_foreign_attribute'], 0.0)
        self.assertLess(abs(m['A_strong+B_AUTHZ']['pr_auc']-m['A_strong']['pr_auc']), .15)
        self.assertEqual(m['rule_oa_foreign']['recall'], 0.0)

    def test_thresholds_come_from_calibration_negatives_only(self):
        r = self.run_with(1.0)
        self.assertEqual(r['thresholds_from'], 'calibration negatives only')
        self.assertFalse(r['independent_episode_count_verified'])

    def test_merge_requires_matching_authz_windows(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            base = frame(0, 1.0, 1)[['entity', 'window_start', 'window_end', 'label']]
            base.to_csv(Path(tmp)/'prepared.csv', index=False)
            partial = frame(0, 1.0, 1).iloc[:10][['entity', 'window_start', 'window_end'] + ex.B_AUTHZ]
            partial.to_csv(Path(tmp)/'authz.csv', index=False)
            with self.assertRaisesRegex(ValueError, 'without B_authz'):
                ex.merge(Path(tmp)/'prepared.csv', Path(tmp)/'authz.csv')


if __name__ == '__main__':
    unittest.main()


class GuardTests(unittest.TestCase):
    def test_same_frame_for_all_partitions_is_rejected(self):
        f = frame(0, 1.0, 1)
        with self.assertRaises(ValueError):
            ex.evaluate(f, f.copy(), f.copy(), PROTOCOL)

    def test_missing_buffer_between_partitions_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'buffer'):
            ex.evaluate(frame(0, 1.0, 1), frame(54000, 1.0, 2), frame(402000, 1.0, 3), PROTOCOL)

