from pathlib import Path
import sys
import unittest

import pandas as pd
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
from test_ab_features import event
import b_timing_control as control


class TimingControlTests(unittest.TestCase):
    def test_HTTP_control_never_observes_OPA_timing_or_identities(self):
        http = event(1000, "envoy", code="200")
        original = control.summaries([http])
        changed = control.summaries([dict(http, src="other", dst="another"), event(999, decision=False)])
        self.assertEqual(original, changed)

    def test_matched_deadline_includes_request_just_before_boundary(self):
        traces = control.summaries([event(899, "envoy", code="200")])
        windows = pd.DataFrame([dict(window_start=900, window_end=1200)])
        self.assertEqual(control.derive(windows, traces)[0]["hcd_n_obj"], 1)

    def test_future_request_cannot_change_closed_HTTP_control_window(self):
        http = event(1000, "envoy", rid="old", code="200")
        future = event(1300, "envoy", rid="future", code="200")
        windows = pd.DataFrame([dict(window_start=900, window_end=1200)])
        first = control.derive(windows, control.summaries([http]))[0]
        second = control.derive(windows, control.summaries([http, future]))[0]
        for key in first:
            np.testing.assert_equal(first[key], second[key])


if __name__ == "__main__":
    unittest.main()
