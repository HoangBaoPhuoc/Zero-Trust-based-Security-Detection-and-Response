"""Regression checks for acceptance verdicts and live BOLA scoring boundaries."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
import evaluate
import score


class AcceptanceTests(unittest.TestCase):
    def test_high_recall_does_not_pass_excessive_false_positives(self):
        result = {
            "metrics": {"A+B": {"recall_at_val_thr": .98, "fpr_at_val_thr": .0182,
                                  "recall_at_fpr_oracle": .97}},
            "ci_pr_auc_AB_minus_A": [.001, .01],
            "ci_pr_auc_AB_minus_baseline": [.8, .9], "best_baseline": "n_obj_new",
            "negative_control_pr_auc": .12, "base_rate_test": .13,
            "unseen_variant": {"recall_at_val_thr": .75, "fpr_at_val_thr": .02},
        }
        verdict = evaluate.verdict(result, .01)
        self.assertTrue(verdict[0].endswith("CHƯA ĐẠT"))
        self.assertTrue(verdict[-1].endswith("CHƯA ĐẠT"))

    def test_user_model_excludes_workloads_and_suppresses_cold_start(self):
        rows = pd.DataFrame([
            {"entity": entity, "entity_type": kind, "n_req": 10, "hist_sec": history,
             "window_start": 0., "window_end": 300.}
            for entity, kind, history in (("waf", "workload", 7200),
                                          ("testuser01", "user", 60),
                                          ("testuser02", "user", 7200))
        ])
        model = SimpleNamespace(predict_proba=lambda x: np.tile([.1, .9], (len(x), 1)))
        bundle = {"model": model, "feature_cols": ["n_req"], "threshold": .5,
                  "scope": "same-user", "warmup_sec": 1800}
        with tempfile.TemporaryDirectory() as folder:
            args = SimpleNamespace(loki="unused", window=300, step=60, out=folder,
                                   threshold=.7, post=False, incident_url="unused")
            with patch.object(score, "featurize_recent", return_value=rows):
                self.assertEqual(score.run_once(args, bundle), 1)
            records = [json.loads(line) for line in Path(folder, "shadow_scores.jsonl").read_text().splitlines()]
        self.assertEqual({r["entity"] for r in records}, {"testuser01", "testuser02"})
        cold = next(r for r in records if r["entity"] == "testuser01")
        self.assertTrue(cold["warmup"])
        self.assertFalse(cold["alert"])
        self.assertTrue(all(r["threshold"] == .7 for r in records))


if __name__ == "__main__":
    unittest.main()
