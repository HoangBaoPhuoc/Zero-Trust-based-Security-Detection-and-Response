"""Guard the evaluation boundary and post-freeze confirmation contract."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
import ab_features as ab
import evaluate_ab as evaluate
import confirm_ab as confirm


class EvaluationBoundaryTests(unittest.TestCase):
    def test_historical_test_file_is_excluded_before_reading(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            pd.DataFrame([dict(chunk_id="c0022-dev", label="benign", scenario="", variant_group="", run_id="")]).to_csv(root / "c0022-dev.csv.gz", index=False)
            (root / "c0023-test.csv.gz").write_text("invalid; must never be read")
            frame, paths = evaluate.load_tables(str(root / "*.csv.gz"), "c0022")
            self.assertEqual(len(frame), 1)
            self.assertEqual([p.name for p in paths], ["c0022-dev.csv.gz"])

    def test_models_cannot_use_QA_or_identifiers_as_features(self):
        forbidden = set(ab.QA_COLS + ["entity", "run_id", "label", "variant_group", "chunk_id", "scenario"])
        for columns in evaluate.CONFIGS.values():
            self.assertFalse(forbidden.intersection(columns))
        self.assertEqual(evaluate.CONFIGS["A"], list(ab.fv.FEATURES_A))

    def test_confirmation_refuses_pre_freeze_data_before_loading_model(self):
        old = pd.DataFrame([dict(window_start=99)])
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(confirm, "verify", return_value={"frozen_at_epoch": 100}), patch.object(confirm.experiment, "load_tables", return_value=(old, [])), patch.object(confirm.joblib, "load") as load:
                with self.assertRaisesRegex(ValueError, "after model freeze"):
                    confirm.evaluate(Path(folder), "unused", Path(folder) / "out")
                load.assert_not_called()

    def test_freeze_verification_rejects_modified_code_or_artifact(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source = root / "source"
            source.write_text("original")
            (root / "ab-freeze.json").write_text(json.dumps({"sha256": {str(source): ab.sha256(source)}}))
            confirm.verify(root)
            source.write_text("modified")
            with self.assertRaisesRegex(ValueError, "Changed after freeze"):
                confirm.verify(root)


if __name__ == "__main__":
    unittest.main()
