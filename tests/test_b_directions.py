"""Causality and source-boundary tests for the new B methods."""
from pathlib import Path
import sys
import unittest

import numpy as np
import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
from test_ab_features import event, AWS, OS
import b_direction_features as b
import b_http_controls as controls
from evaluate_b_directions import A_SETS, B_SETS, oof_splits


class RequestGraphTests(unittest.TestCase):
    def test_concurrent_requests_are_not_spliced_together(self):
        events = [event(1000, rid="one"), event(1001, rid="two", dst=AWS + "workshop"),
                  event(1002, rid="one", src=OS + "identity", dst=AWS + "backend")]
        traces, _ = b.requests(events)
        self.assertEqual(sorted(len(t["graph"]) for t in traces), [1, 2])

    def test_future_hop_cannot_change_a_finalized_trace_or_window(self):
        records = [event(1000), event(1002, dst=AWS + "workshop")]
        original, _ = b.requests(records)
        changed, qa = b.requests(records + [event(1300, dst=AWS + "future")])
        self.assertEqual(original, changed)
        self.assertEqual(qa["late"], 1)
        left = b.Context(original).features(900, 1200)
        right = b.Context(changed).features(900, 1200)
        for key in left:
            np.testing.assert_equal(left[key], right[key])

    def test_deadline_on_window_end_does_not_enter_window(self):
        traces, _ = b.requests([event(1195)])
        self.assertEqual(b.Context(traces).features(900, 1200)["rb_n_trace"], 0)

    def test_history_is_conditioned_on_route_and_excludes_current_window(self):
        old = event(500, rid="old")
        first = event(1000, rid="first")
        second = event(1100, rid="second")
        first["path"] = second["path"] = "/workshop/api/mechanic/mechanic_report?report_id=7"
        traces, _ = b.requests([event(499, "envoy", rid="old", code="200"), old, first, second])
        result = b.Context(traces).features(900, 1200)
        self.assertEqual(result["rb_unseen_graph_rate"], 1)
        self.assertEqual(result["ib_known_object_new_route_rate"], 1)

    def test_history_expires_and_query_values_are_never_route_features(self):
        one = event(0, rid="old")
        two = event(8000, rid="new")
        one["path"] = "/reports?report_id=secret1&page=2"
        two["path"] = "/reports?page=5&report_id=secret2"
        self.assertEqual(b.route(one), b.route(two))
        traces, _ = b.requests([one, two])
        context = b.Context(traces)
        self.assertEqual(context.features(7900, 8200)["rb_unseen_graph_rate"], 1)

    def test_unknown_principal_cannot_become_graph_edge(self):
        traces, _ = b.requests([event(1000, src="10.0.0.1", dst="")])
        result = b.Context(traces).features(900, 1200)
        self.assertTrue(np.isnan(result["rb_mean_hops"]))
        self.assertEqual(result["qa_valid_trace_fraction"], 0)

    def test_HTTP_control_is_invariant_to_OPA_and_SPIFFE_changes(self):
        http = event(1000, "envoy", code="200")
        first = controls.http_features([http])
        changed = dict(http, src="untrusted", dst="other")
        second = controls.http_features([changed, event(1001, decision=False)])
        self.assertEqual(first, second)

    def test_temporal_OOF_excludes_buffer_and_future_chunks(self):
        frame = pd.DataFrame([{"chunk": f"c{i:04d}", "y": label} for i in range(1, 14) for label in (0, 1)])
        suite = {"OOF_folds": [{"fit_through": "c0006", "buffer": "c0007", "predict": ["c0008", "c0009"]}]}
        train, held = next(oof_splits(frame, suite))
        self.assertLess(train.chunk.max(), held.chunk.min())
        self.assertNotIn("c0007", set(train.chunk) | set(held.chunk))

    def test_models_never_take_raw_identity_or_quality_or_label_columns(self):
        forbidden = {"entity", "run_id", "label", "scenario", "variant_group", "src", "dst", "req_id"}
        for columns in list(A_SETS.values()) + list(B_SETS.values()):
            self.assertFalse(set(columns) & forbidden)
            self.assertFalse(any(c.startswith("qa_") for c in columns))


if __name__ == "__main__":
    unittest.main()
