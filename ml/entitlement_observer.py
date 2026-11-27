"""Read-only entitlement context. Missing/incomplete rights are UNKNOWN, not DENY.

This is an extension feasibility tool, not a replacement label source. The
producer must be a trusted application/authorization service; caller headers,
attack ledgers and victim lists are never accepted as entitlement evidence.
"""
import argparse
import json
from pathlib import Path

TRUSTED_SOURCES = {"application_authorization_service", "application_owner_endpoint", "application_authenticated_creation"}


def validate(record):
    if record.get("source") not in TRUSTED_SOURCES:
        raise ValueError("Entitlements must come from an application authority")
    if record.get("source") != "application_authorization_service" and record.get("complete_policy"):
        raise ValueError("Ownership/creation alone is not a complete permission policy")
    for key in ("resource_type", "resource_id", "observed_at", "valid_until", "grants", "evidence_sha256"):
        if key not in record:
            raise ValueError("Missing entitlement evidence: " + key)
    if not record["observed_at"] < record["valid_until"]:
        raise ValueError("Invalid evidence lifetime")
    if record.get("complete_policy") and not record.get("policy_version"):
        raise ValueError("Complete permission policy needs a version")
    if len(record["evidence_sha256"]) != 64 or any(c not in "0123456789abcdef" for c in record["evidence_sha256"]):
        raise ValueError("Evidence hash must be SHA256")
    return record


class Observer:
    def __init__(self, records):
        self.records = [validate(record) for record in records]

    def check(self, user, resource_type, resource_id, action, timestamp):
        candidates = [r for r in self.records if r["resource_type"] == resource_type
                      and str(r["resource_id"]) == str(resource_id)
                      and r["observed_at"] <= timestamp < r["valid_until"]]
        if not candidates:
            return {"decision": "UNKNOWN", "reason": "no_current_authoritative_evidence"}
        latest = max(r["observed_at"] for r in candidates)
        newest = [r for r in candidates if r["observed_at"] == latest]
        if len({json.dumps(r, sort_keys=True) for r in newest}) > 1:
            return {"decision": "UNKNOWN", "reason": "conflicting_authoritative_evidence"}
        record = newest[0]
        if any(g["user"] == user and action in g["actions"] for g in record["grants"]):
            decision, reason = "ALLOW", "explicit_grant"
        elif record.get("complete_policy") and action in record.get("complete_actions", []):
            decision, reason = "DENY", "absent_from_complete_permission_policy"
        else:
            decision, reason = "UNKNOWN", "ownership_or_partial_grants_do_not_prove_denial"
        return {"decision": decision, "reason": reason, "policy_version": record.get("policy_version"),
                "evidence_sha256": record["evidence_sha256"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--requests", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if args.out.exists():
        raise SystemExit("Preserve previous results")
    observer = Observer([json.loads(line) for line in args.evidence.read_text().splitlines() if line.strip()])
    result = []
    for line in args.requests.read_text().splitlines():
        request = json.loads(line)
        result.append({"request_id": request.get("request_id"), **observer.check(
            request["user"], request["resource_type"], request["resource_id"], request["action"], request["timestamp"])})
    args.out.write_text(json.dumps(result, indent=2))
