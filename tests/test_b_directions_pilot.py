import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("pilot", Path(__file__).with_name("b_directions_pilot.py"))
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class FakeClient:
    def __init__(self, config, out):
        self.ids, self.sequence, self.n = {}, 0, 0

    def request(self, user, method, path, payload=None, phase="setup"):
        self.sequence += 1
        row = {"sequence": self.sequence, "end": 100 + self.sequence, "response_sha256": "a" * 64}
        if path.endswith("/vehicle/vehicles"):
            return 200, [{"uuid": user + "-vehicle", "vin": user + "-vin"}], row
        if path.endswith("/mechanic/"):
            return 200, {"mechanics": [{"mechanic_code": "one"}]}, row
        if method == "POST":
            self.n += 1
            self.ids[self.n] = payload["vin"]
            return 200, {"response_from_mechanic_api": {"id": self.n}}, row
        rid = int(path.rsplit("=", 1)[1])
        if rid not in self.ids:
            return 404, {}, row
        return 200, {"vehicle": {"vin": self.ids[rid]}}, row


class PilotTests(unittest.TestCase):
    def test_full_offline_pilot_requires_real_foreign_vin_and_keeps_unknown_attempts(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(pilot, "Client", FakeClient):
            out = Path(tmp)
            result = pilot.run({"jars": {u: "unused" for u in ("one", "two", "three")}, "mechanic_api": "unused"}, out)
            self.assertEqual(result["created_reports"], 6)
            self.assertEqual(result["verified_legitimate_reads"], 18)
            self.assertGreater(result["confirmed_BOLA_reads"], 0)
            labels = json.loads((out / "labels-offline.json").read_text())
            self.assertIn("unverified_attempt", {r["label"] for r in labels})
            grants = [json.loads(line) for line in (out / "entitlements.jsonl").read_text().splitlines()]
            self.assertTrue(all(not r["complete_policy"] for r in grants))

    def test_unverified_report_creation_or_body_is_rejected(self):
        for body in ({}, {"response_from_mechanic_api": {"id": 0}}, {"response_from_mechanic_api": {"id": True}}):
            with self.assertRaises(ValueError):
                pilot.report_id(body)
        self.assertFalse(pilot.report_matches({}, "vin"))
        self.assertFalse(pilot.report_matches({"vehicle": {"vin": "other"}}, "vin"))


if __name__ == "__main__":
    unittest.main()
