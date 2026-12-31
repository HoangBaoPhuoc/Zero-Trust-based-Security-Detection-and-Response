"""Regression checks for the repaired proposal experiment."""
import sys
from pathlib import Path
import unittest
import pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import proposal_ab as repair
import ab_features as ab

class ProposalTests(unittest.TestCase):
    def test_primary_is_core_and_does_not_weaken_A(self):
        self.assertEqual(repair.CONFIGS['A'], ab.A_COLS)
        self.assertEqual(repair.CONFIGS['A+B_proposal'], ab.A_COLS + ab.B_CORE)
        self.assertFalse(set(ab.QA_COLS) & set(repair.CONFIGS['A+B_proposal']))
        self.assertFalse(any(c.startswith('ib_') for c in repair.CONFIGS['A+B_proposal']))

    def row(self):
        r = {c: 0.0 for c in ab.A_COLS + ab.B_CORE + ab.QA_COLS}
        r.update(n_req=10, qa_n_http=10, qa_n_opa=2, qa_decision_coverage=1,
                 b_pdp_deny_count=1, b_pdp_deny_rate=.5)
        return r

    def test_mixed_http_denominator_is_rejected(self):
        r=self.row()
        repair.validate_sources(pd.DataFrame([r]))
        r['b_pdp_deny_rate']=1/12
        with self.assertRaisesRegex(ValueError, 'denominator'):
            repair.validate_sources(pd.DataFrame([r]))

    def test_missing_decisions_cannot_be_treated_as_allow(self):
        r=self.row(); r.update(qa_decision_coverage=0,b_pdp_deny_count=0,b_pdp_deny_rate=0)
        with self.assertRaisesRegex(ValueError, 'remain NaN'):
            repair.validate_sources(pd.DataFrame([r]))
        r['b_pdp_deny_rate']=float('nan')
        repair.validate_sources(pd.DataFrame([r]))

if __name__=='__main__': unittest.main()
