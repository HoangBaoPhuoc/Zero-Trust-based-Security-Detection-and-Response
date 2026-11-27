import sys, unittest
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import authz_evidence_quality as q
import object_authz_features as oaf
from test_regime3_evaluate_smoke import block


def with_oa(frame):
    f = frame.copy(); atk = f.label.eq('attack')
    f['oa_n_object'] = 3
    f['oa_n_foreign'] = np.where(atk, 2, 0)
    f['oa_n_owner'] = np.where(atk, 0, 2)
    f['oa_n_unknown'] = f.oa_n_object - f.oa_n_owner - f.oa_n_foreign
    f['oa_foreign_rate'] = f.oa_n_foreign / f.oa_n_object
    f['oa_unknown_rate'] = f.oa_n_unknown / f.oa_n_object
    return f


class Quality(unittest.TestCase):
    def test_rate_zero_and_thinned_run_end_to_end(self):
        rng = np.random.default_rng(5)
        fit = with_oa(block(rng, 0, 400, 'F', 'train:burst', 40, 'c1'))
        cal = with_oa(block(rng, 400 * 60 + 20000, 300, 'C', 'train:burst', 12, 'c2'))
        test = with_oa(block(rng, 400 * 60 + 20000 + 300 * 60 + 20000, 400, 'T', 'holdout:slow', 40, 'c3'))
        prot = dict(minimum_history_seconds=7200, buffer_seconds=7500, seed=11, target_fpr=0.01,
                    bootstrap_block_seconds=3600, bootstrap_repeats=30)
        res = q.evaluate(fit, cal, test, prot, rates=(0.0, 0.5))
        self.assertEqual([r['rate'] for r in res['results']], [0.0, 0.5])
        full, thin = res['results']
        # With complete evidence the ownership rule is near perfect on this synthetic layout; thinning must hurt it.
        self.assertGreater(full['metrics']['rule_oa_foreign']['recall'], thin['metrics']['rule_oa_foreign']['recall'])
        self.assertEqual(set(full['by_evidence_state']['rule_oa_foreign']), set(q.STATES))


if __name__ == '__main__':
    unittest.main()
