import sys, unittest
from pathlib import Path
import numpy as np
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import authz_evidence_quality as q


def frame(n=2000, seed=1):
    r = np.random.default_rng(seed)
    n_obj = r.integers(0, 6, n)
    foreign = np.minimum(r.integers(0, 3, n), n_obj)
    owner = np.minimum(r.integers(0, 4, n), n_obj - foreign)
    f = pd.DataFrame(dict(oa_n_object=n_obj, oa_n_owner=owner, oa_n_foreign=foreign, y=(foreign > 0).astype(int)))
    f['oa_n_unknown'] = f.oa_n_object - f.oa_n_owner - f.oa_n_foreign
    f['oa_foreign_rate'] = np.where(n_obj > 0, f.oa_n_foreign / np.where(n_obj > 0, n_obj, 1), 0.0)
    f['oa_unknown_rate'] = np.where(n_obj > 0, f.oa_n_unknown / np.where(n_obj > 0, n_obj, 1), 0.0)
    return f


class Thinning(unittest.TestCase):
    def test_rate_zero_is_identity(self):
        f = frame(); g = q.thin(f, 0.0, 3)
        self.assertTrue(g[['oa_n_owner', 'oa_n_foreign', 'oa_n_unknown']].equals(f[['oa_n_owner', 'oa_n_foreign', 'oa_n_unknown']]))

    def test_counts_are_conserved_and_never_negative(self):
        g = q.thin(frame(), 0.5, 3)
        self.assertTrue((g.oa_n_owner + g.oa_n_foreign + g.oa_n_unknown == g.oa_n_object).all())
        self.assertTrue((g[['oa_n_owner', 'oa_n_foreign', 'oa_n_unknown']] >= 0).all().all())

    def test_only_demotes_to_unknown(self):
        f = frame(); g = q.thin(f, 0.5, 3)
        self.assertTrue((g.oa_n_foreign <= f.oa_n_foreign).all() and (g.oa_n_owner <= f.oa_n_owner).all())
        self.assertTrue((g.oa_n_unknown >= f.oa_n_unknown).all())

    def test_deterministic_and_fraction(self):
        f = frame(20000)
        a, b = q.thin(f, 0.3, 7), q.thin(f, 0.3, 7)
        self.assertTrue(a.equals(b))
        kept = a.oa_n_foreign.sum() / f.oa_n_foreign.sum()
        self.assertAlmostEqual(kept, 0.7, delta=0.03)

    def test_invalid_rate(self):
        with self.assertRaises(ValueError):
            q.thin(frame(10), 1.5, 1)


class States(unittest.TestCase):
    def test_state_partition(self):
        f = frame(); s = q.state(f)
        self.assertTrue(s[f.oa_n_object == 0].isna().all())
        has = f.oa_n_object > 0
        self.assertEqual(s[has].isin(q.STATES).all(), True)
        self.assertTrue((s[has & (f.oa_n_foreign > 0)] == 'foreign').all())

    def test_rule_cannot_fire_outside_foreign_state(self):
        f = frame(); f['y'] = 1
        res = q.by_state(f, {'rule': f.oa_foreign_rate.to_numpy()}, {'rule': 1e-9})['rule']
        self.assertEqual(res['unknown_only']['recall'] or 0.0, 0.0)
        self.assertEqual(res['owner_only']['recall'] or 0.0, 0.0)
        self.assertEqual(res['foreign']['recall'], 1.0)


if __name__ == '__main__':
    unittest.main()
