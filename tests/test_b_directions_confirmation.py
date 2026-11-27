from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
import confirm_b_directions as confirm


class ConfirmationTests(unittest.TestCase):
    def test_old_data_rejected_before_loading_models(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pd.DataFrame([{"window_start": 99}]).to_csv(root / "old.csv", index=False)
            with patch.object(confirm, "verify", return_value={"frozen_at_epoch": 100}), patch.object(confirm.joblib, "load") as load:
                with self.assertRaisesRegex(ValueError, "predates"):
                    confirm.evaluate(root, root / "old.csv", root / "out")
                load.assert_not_called()

    def test_missing_positive_HTTP_is_not_silently_filtered_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            frame = pd.DataFrame([dict(window_start=101, entity="u", hist_sec=1800, label="attack",
                                       scenario="bola", variant_group="holdout:slow", run_id="r", qa_n_http=0)])
            frame.to_csv(root / "future.csv", index=False)
            with patch.object(confirm, "verify", return_value={"frozen_at_epoch": 100}), patch.object(confirm.joblib, "load", return_value={"metadata": {"cohort": ["u"]}}):
                with self.assertRaisesRegex(ValueError, "HTTP coverage"):
                    confirm.evaluate(root, root / "future.csv", root / "out")

    def test_modified_artifact_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            artifact = root / "model"
            artifact.write_text("before")
            (root / "freeze.json").write_text(json.dumps({"sha256": {str(artifact): confirm.ab.sha256(artifact)}}))
            confirm.verify(root)
            artifact.write_text("after")
            with self.assertRaisesRegex(ValueError, "Changed after freeze"):
                confirm.verify(root)


if __name__ == "__main__":
    unittest.main()
