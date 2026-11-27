import sys, unittest
from pathlib import Path
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import bola_experiment as exp
import campaign_eligibility as ce


def frame():
    rows = [dict(label='attack', hist_sec=9000, qa_n_http=4, variant_group='train:burst', pair_id='U001'),
            dict(label='attack', hist_sec=9000, qa_n_http=4, variant_group='holdout:slow', pair_id='U002'),
            dict(label='benign', hist_sec=9000, qa_n_http=30, variant_group='', pair_id=''),
            dict(label='benign', hist_sec=100, qa_n_http=30, variant_group='', pair_id=''),       # too little history
            dict(label='attack_idle', hist_sec=9000, qa_n_http=0, variant_group='train:burst', pair_id='U001')]
    return pd.DataFrame(rows)


class Eligibility(unittest.TestCase):
    def test_attack_only_units_are_accepted_by_the_unpaired_rule(self):
        out, meta = ce.eligible_unpaired(frame(), 7200)
        self.assertEqual(sorted(out.y.tolist()), [0, 1, 1])
        self.assertEqual(meta['pairing'], 'unpaired_campaign_design')

    def test_the_matched_pair_rule_would_reject_the_same_frame(self):
        with self.assertRaises(ValueError):
            exp.eligible(frame(), 7200, False)      # why the campaign needs the unpaired rule

    def test_history_and_coverage_rules_are_kept(self):
        out, _ = ce.eligible_unpaired(frame(), 50)
        self.assertEqual(len(out), 4)               # now the low-history benign row qualifies, idle/no-HTTP still excluded
        with self.assertRaises(ValueError):
            ce.eligible_unpaired(frame().assign(label='benign'), 7200)    # one class only


if __name__ == '__main__':
    unittest.main()
