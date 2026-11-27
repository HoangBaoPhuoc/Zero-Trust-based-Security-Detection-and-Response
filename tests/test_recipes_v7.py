import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ml'))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'services/bff'))
import recipes_v7 as r


class Recipes(unittest.TestCase):
    def test_guard_passes_and_sizes(self):
        sizes = r.check()
        self.assertGreater(sizes['B'], sizes['A'])

    def test_a_has_no_zt_columns(self):
        self.assertFalse(set(r.A) & (set(r.ZT) | set(r.OA)))
        self.assertFalse([c for c in r.A if c.startswith(r.FORBIDDEN_PREFIXES)])

    def test_guard_catches_a_leak(self):
        r.A.append('oa_n_foreign')
        try:
            with self.assertRaises(ValueError):
                r.check()
        finally:
            r.A.pop()

    def test_b_is_a_plus_exactly_the_zt_groups(self):
        self.assertEqual(set(r.RECIPES['B']) - set(r.A), set(r.ZT) | set(r.OA))


if __name__ == '__main__':
    unittest.main()
