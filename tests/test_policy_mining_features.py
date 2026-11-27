import sys, unittest
from pathlib import Path
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import policy_mining_features as pm


def hist(events):
    h = pm.History()
    for ts, user, objs in events:
        h.add(ts, user, objs)
    return h.finish()


class Features(unittest.TestCase):
    def test_own_object_is_not_other_prior(self):
        h = hist([(10, 'a', {'v1'}), (500, 'a', {'v1'})])
        f = h.features('a', 400, 700)
        self.assertEqual((f['pm_n_obj_other_prior'], f['pm_n_first_by_other'], f['pm_n_unseen_anywhere']), (0, 0, 0))

    def test_foreign_object_already_touched_by_owner(self):
        h = hist([(10, 'owner', {'v1'}), (500, 'att', {'v1'})])
        f = h.features('att', 400, 700)
        self.assertEqual((f['pm_n_obj_other_prior'], f['pm_n_first_by_other'], f['pm_frac_obj_other_prior']), (1, 1, 1.0))
        self.assertEqual(f['pm_max_other_users'], 1)

    def test_object_nobody_touched_before_is_unseen(self):
        f = hist([(500, 'a', {'v9'})]).features('a', 400, 700)
        self.assertEqual((f['pm_n_unseen_anywhere'], f['pm_n_obj_other_prior']), (1, 0))

    def test_strict_causality_future_events_change_nothing(self):
        base = [(10, 'owner', {'v1'}), (500, 'att', {'v1'})]
        a = hist(base).features('att', 400, 700)
        b = hist(base + [(900, 'other', {'v1'}), (2000, 'zed', {'v1'})]).features('att', 400, 700)
        self.assertEqual(a, b)
        c = hist([(450, 'owner', {'v1'}), (500, 'att', {'v1'})]).features('att', 400, 700)   # owner first seen INSIDE the window
        self.assertEqual((c['pm_n_obj_other_prior'], c['pm_n_unseen_anywhere']), (0, 1))

    def test_no_label_or_oa_columns_are_read(self):
        f = pd.DataFrame(dict(entity=['att'], window_start=[400], window_end=[700], y=[1], oa_n_foreign=[5]))
        h = hist([(10, 'owner', {'v1'}), (500, 'att', {'v1'})])
        g = pm.add_pm(f, h); f2 = f.assign(y=0, oa_n_foreign=0)
        self.assertEqual(g[pm.PM_COLUMNS].values.tolist(), pm.add_pm(f2, h)[pm.PM_COLUMNS].values.tolist())

    def test_empty_window_is_zero(self):
        h = hist([(10, 'a', {'v1'})])
        self.assertEqual(h.features('a', 400, 700), dict(pm_n_obj_other_prior=0, pm_frac_obj_other_prior=0.0, pm_n_first_by_other=0,
                                                         pm_n_unseen_anywhere=0, pm_max_other_users=0))


if __name__ == '__main__':
    unittest.main()
