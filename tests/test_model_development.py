"""Check causal feature boundaries and separation of development from test."""
import json
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
import evaluate as ev
from develop_candidate import augment, load_development, upper_tail_threshold
from object_context import IntervalObjects, add_object_context
from confirm_candidate import evaluate as evaluate_confirmation


class DevelopmentTests(unittest.TestCase):
    def test_current_requests_do_not_make_themselves_familiar(self):
        frame = pd.DataFrame([
            {"entity": "u", "window_start": 1800, "window_end": 2100},
            {"entity": "u", "window_start": 2100, "window_end": 2400},
        ], index=[4, 9])
        events = [(0, "u", ("uuid:old",)), (100, "u", ("uuid:old",)),
                  (1900, "u", ("uuid:new",)), (2200, "u", ("uuid:new",)),
                  (1000, "other_user", ("uuid:new",))]
        result = add_object_context(frame, events)
        self.assertEqual(list(result.index), [4, 9])
        self.assertEqual(result.loc[4, "ctx_uuid_unseen_30m"], 1)
        self.assertEqual(result.loc[9, "ctx_uuid_unseen_30m"], 0)
        self.assertEqual(result.loc[4, "ctx_n_uuid_2h"], 2)
        # A future event and an event exactly at window_end are excluded.
        changed = add_object_context(frame.iloc[:1], events + [(2100, "u", ("uuid:future",))])
        pd.testing.assert_frame_equal(result.loc[[4]], changed)

    def test_empty_gaps_remove_stale_objects(self):
        interval = IntervalObjects([10, 20, 10000], [("a",), ("a", "b"), ("c",)])
        self.assertEqual(interval.advance(0, 30), {"a", "b"})
        self.assertEqual(interval.advance(9000, 10001), {"c"})
        with self.assertRaises(ValueError):
            interval.advance(0, 30)

    def test_ties_in_float32_cannot_inflate_calibration_fpr(self):
        scores = np.array([.1] * 980 + [.9] * 20, dtype=np.float32)
        threshold = upper_tail_threshold(scores, .005)
        self.assertEqual(int((scores >= threshold).sum()), 0)

    def test_augmentation_preserves_background_and_policy_signals(self):
        frame = pd.DataFrame([{"y": 1, "variant_group": "train:bola_burst",
                               "n_obj": 4, "n_obj_new": 2, "n_req": 100,
                               "deny_count": 7, "deny_rate": .07, "n_dst": 3}])
        result = augment(frame, [.25, .5])
        self.assertEqual(result["n_req"].tolist(), [100, 100, 100])
        self.assertEqual(result["deny_count"].tolist(), [7, 7, 7])
        self.assertTrue((result["n_obj_new"] <= result["n_obj"]).all())

    def test_historical_test_csv_is_not_opened(self):
        row = {c: 0 for c in ev.V2_A + ev.V2_B}
        row.update(entity="testuser01", entity_type="user", window_start=0, window_end=300,
                   chunk_id="c0001-demo", label="benign", scenario="", variant_group="", run_id="")
        with tempfile.TemporaryDirectory() as folder:
            pd.DataFrame([row]).to_csv(Path(folder, "c0001-demo.csv"), index=False)
            Path(folder, "c0025-do-not-open.csv").write_text("not a feature table")
            frame, files = load_development(str(Path(folder, "*.csv")),
                {"selection_must_not_read_chunks_after": "c0022"})
        self.assertEqual(len(files), 1)
        self.assertEqual(set(frame["chunk"]), {"c0001"})

    def test_confirmation_rejects_data_from_before_freeze(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "candidate.joblib").write_bytes(b"not loaded before timestamp check")
            (root / "comparators.joblib").write_bytes(b"not loaded before timestamp check")
            checksum = hashlib.sha256((root / "candidate.joblib").read_bytes()).hexdigest()
            (root / "confirmation-freeze.json").write_text(json.dumps({
                "candidate_sha256": checksum, "comparators_sha256": checksum,
                "code_sha256": {}, "frozen_at_epoch": 2000,
            }))
            pd.DataFrame([{"window_start": 1000}]).to_csv(root / "old.csv", index=False)
            args = SimpleNamespace(candidate_dir=folder, out=str(root / "result"),
                                   features=str(root / "old.csv"))
            with self.assertRaisesRegex(SystemExit, "predates model freeze"):
                evaluate_confirmation(args)


if __name__ == "__main__":
    unittest.main()
