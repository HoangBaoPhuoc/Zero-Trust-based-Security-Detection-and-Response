from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ml"))
from entitlement_observer import Observer


def evidence(**changes):
    record = dict(source="application_owner_endpoint", resource_type="vehicle", resource_id="one",
                  observed_at=10, valid_until=20, grants=[{"user": "owner", "actions": ["read"]}],
                  evidence_sha256="a" * 64, complete_policy=False)
    return dict(record, **changes)


class EntitlementTests(unittest.TestCase):
    def test_explicit_grant_is_allow_but_nonowner_is_unknown(self):
        observer = Observer([evidence()])
        self.assertEqual(observer.check("owner", "vehicle", "one", "read", 12)["decision"], "ALLOW")
        self.assertEqual(observer.check("other", "vehicle", "one", "read", 12)["decision"], "UNKNOWN")

    def test_complete_authoritative_policy_can_deny(self):
        observer = Observer([evidence(source="application_authorization_service", complete_policy=True,
                                      policy_version="v1", complete_actions=["read"])])
        self.assertEqual(observer.check("other", "vehicle", "one", "read", 12)["decision"], "DENY")
        self.assertEqual(observer.check("other", "vehicle", "one", "write", 12)["decision"], "UNKNOWN")

    def test_future_or_expired_evidence_is_not_used(self):
        observer = Observer([evidence()])
        for timestamp in (9, 20, 21):
            self.assertEqual(observer.check("owner", "vehicle", "one", "read", timestamp)["decision"], "UNKNOWN")

    def test_attack_ledger_is_not_an_entitlement_authority(self):
        with self.assertRaises(ValueError):
            Observer([evidence(source="attack_runner")])

    def test_cannot_treat_ownership_as_complete_policy(self):
        with self.assertRaises(ValueError):
            Observer([evidence(complete_policy=True, policy_version="v1")])

    def test_conflicting_snapshots_fail_to_unknown(self):
        observer = Observer([evidence(), evidence(grants=[])])
        self.assertEqual(observer.check("owner", "vehicle", "one", "read", 12)["decision"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
