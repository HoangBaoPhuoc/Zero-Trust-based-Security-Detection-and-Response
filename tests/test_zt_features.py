import sys
import unittest
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ml'))
import zt_features as zt

BFF = zt.TRUSTED_CALLER
DST = 'spiffe://ztlab.local/openstack/crapi-identity'


def ev(user, ts, obj, verdict, src=BFF):
    return dict(user=user, ts=ts, kind='vehicle', obj=obj, verdict=verdict, src=src, dst=DST)


def table(entity='u', start=0, end=300):
    return pd.DataFrame(dict(entity=[entity], window_start=[start], window_end=[end]))


class ZtFeatures(unittest.TestCase):
    def test_path_parsing(self):
        self.assertEqual(zt.object_from_path('/identity/api/v2/vehicle/e2dc4446-16f7-4c52-8dba-5cc7a2ea25ca/location'),
                         ('vehicle', 'e2dc4446-16f7-4c52-8dba-5cc7a2ea25ca'))
        self.assertIsNone(zt.object_from_path('/health'))

    def test_known_scope_means_no_deviation(self):
        events = [ev('u', 1, 'A', 'owner'), ev('u', 400, 'A', 'owner')]
        row = zt.windows(table(start=300, end=700), events).iloc[0]
        self.assertEqual(row.zt_scope_deviation_rate, 0.)
        self.assertEqual(row.zt_relation_novelty, 0.)

    def test_foreign_object_deviates_without_using_its_own_verdict(self):
        base = [ev('u', 1, 'A', 'owner')]
        a = zt.windows(table(start=300, end=700), base + [ev('u', 400, 'B', 'foreign')]).iloc[0]
        b = zt.windows(table(start=300, end=700), base + [ev('u', 400, 'B', 'unknown')]).iloc[0]
        self.assertEqual(a.zt_scope_deviation_rate, 1.)
        self.assertEqual(list(a), list(b))   # current verdict must not change any column

    def test_first_ever_request_is_novel_and_future_does_not_leak(self):
        early = zt.windows(table(), [ev('u', 10, 'A', 'unknown'), ev('u', 5000, 'A', 'owner')]).iloc[0]
        self.assertEqual(early.zt_relation_novelty, 1.)
        self.assertEqual(early.zt_scope_deviation_rate, 1.)   # later ownership evidence is not usable

    def test_spiffe_only_is_constant_across_owner_and_foreign(self):
        own = zt.windows(table(), [ev('u', 1, 'A', 'owner')]).iloc[0]
        foe = zt.windows(table(), [ev('u', 1, 'A', 'foreign')]).iloc[0]
        self.assertEqual(own.zt_verified_caller_rate, foe.zt_verified_caller_rate)
        self.assertEqual(own.zt_ctx_consistency, foe.zt_ctx_consistency)

    def test_untrusted_caller_lowers_consistency(self):
        row = zt.windows(table(), [ev('u', 1, 'A', 'owner', src='spiffe://evil/x')]).iloc[0]
        self.assertEqual(row.zt_verified_caller_rate, 0.)
        self.assertEqual(row.zt_ctx_consistency, 0.)


if __name__ == '__main__':
    unittest.main()
