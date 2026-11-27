"""Semantic tests for source separation, OPA deduplication and causal graph history."""
import gzip
import json
import math
from pathlib import Path
import sys
import tempfile
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
import ab_features as ab
import features_v2 as fv

AWS = "spiffe://ztlab.local/aws/"
OS = "spiffe://ztlab.local/openstack/"


def event(ts, stream="opa", rid="r", src=AWS + "bff", dst=OS + "identity", decision=True, code=None):
    return dict(ts=ts, stream=stream, entity="u", entity_type="user", req_id=rid,
                src=src, dst=dst, method="GET", path="/vehicle/11111111-1111-1111-1111-111111111111/location",
                code=code, decision=decision, bytes=100 if stream == "envoy" else None,
                rt=4 if stream == "envoy" else None, posture=None, acr="", objs={"uuid:object"})


def features(events, start=900, end=1200, entity="u", history=None):
    timeline = ab.Timeline(entity, events, history or ab.History())
    return ab.window_features(timeline, timeline.window(start, end), start, end)


class SourceSeparationTests(unittest.TestCase):
    def test_A_ignores_decision_events_and_workload_principals(self):
        http = event(1000, "envoy", code="403")
        first = features([http])
        changed = dict(http, src=AWS + "different", dst=AWS + "different")
        second = features([changed, event(1010, decision=False), event(1020, "bff")])
        self.assertEqual({k: first[k] for k in ab.A_COLS}, {k: second[k] for k in ab.A_COLS})
        self.assertEqual(first["n_req"], 1)
        self.assertEqual(first["pct_4xx"], 1)

    def test_B_deny_rate_uses_only_explicit_OPA_decisions(self):
        rows = [event(1000, rid="allow"), event(1010, rid="deny", decision=False)]
        rows += [event(1020 + i, "envoy", rid=f"http{i}", code="403") for i in range(10)]
        result = features(rows)
        self.assertEqual(result["b_pdp_deny_count"], 1)
        self.assertEqual(result["b_pdp_deny_rate"], .5)

    def test_dedup_preserves_distinct_policy_hops(self):
        rows = [event(1000), event(1001), event(1002, dst=AWS + "workshop")]
        unique = ab.deduplicate(rows)
        self.assertEqual(len(unique), 2)
        self.assertEqual(unique[0]["ts"], 1000)
        http = [event(1000, "envoy", code="200"), event(1001, "envoy", code="200")]
        self.assertEqual(len(ab.deduplicate(http)), 1)

    def test_unknown_identity_does_not_become_same_cloud(self):
        result = features([event(1000, src="10.0.0.1", dst="", decision=False)])
        self.assertEqual(result["b_n_pair"], 0)
        self.assertEqual(result["b_pdp_deny_rate"], 1)
        self.assertEqual(result["qa_principal_coverage"], 0)
        self.assertTrue(math.isnan(result["b_xcloud_ratio"]))

    def test_novelty_is_specific_to_entity_and_recent_history(self):
        state = ab.History()
        ab.Timeline("other_user", [event(0)], state)
        timeline = ab.Timeline("u", [event(1000), event(1200, rid="again"), event(4000, rid="later")], state)
        r1 = ab.window_features(timeline, timeline.window(900, 1100), 900, 1100)
        r2 = ab.window_features(timeline, timeline.window(3900, 4200), 3900, 4200)
        self.assertEqual(r1["b_pair_new_entity"], 1)
        self.assertEqual(r2["b_pair_new_entity"], 0)
        self.assertEqual(r2["b_pair_rare_30m"], 1)

    def test_future_event_cannot_change_closed_window(self):
        rows = [event(1000), event(1050, rid="next", dst=AWS + "workshop")]
        first = features(rows)
        second = features(rows + [event(1200, rid="boundary", dst=OS + "new_service"),
                                  event(1500, rid="future", dst=AWS + "new_service")])
        for col in ab.A_COLS + ab.B_CORE + ab.B_CONTEXT:
            np.testing.assert_equal(first[col], second[col], err_msg=col)
        self.assertEqual(first["b_transition_new_entity"], 1)

    def test_crosscloud_denominator_excludes_unknown_cloud(self):
        result = features([event(1000), event(1010, rid="same", dst=AWS + "workshop"),
                           event(1020, rid="unknown", dst="spiffe://ztlab.local/other/service")])
        self.assertEqual(result["b_xcloud_ratio"], .5)
        self.assertAlmostEqual(result["qa_cloud_coverage"], 2 / 3)

    def test_conflicting_request_user_mapping_is_not_silently_overwritten(self):
        with tempfile.TemporaryDirectory() as folder:
            with gzip.open(Path(folder, "opa.jsonl.gz"), "wt") as file:
                for user in ("testuser01", "testuser02"):
                    body = {"input": {"attributes": {"request": {"http": {"headers": {
                        "x-request-id": "same", "authorization": "Bearer " + fv._jwt({"preferred_username": user})
                    }}}}}}
                    file.write(json.dumps({"line": json.dumps(body)}) + "\n")
            mapping, ambiguous = ab.identity_map(Path(folder), {})
        self.assertNotIn("same", mapping)
        self.assertEqual(ambiguous, {"same"})


if __name__ == "__main__":
    unittest.main()
