#!/usr/bin/env python3
"""One consolidated pre-collection freeze for the B_authz campaign (supersedes the separate partial manifests).

  python3 tests/freeze_b_authz.py freeze --out docs/FREEZE-B-AUTHZ-<stamp>      # writes <out>.sha256 and <out>.runtime.json
  python3 tests/freeze_b_authz.py verify --manifest docs/FREEZE-B-AUTHZ-<stamp>.sha256

Hashes every file that decides what is collected and how it is judged (docs, evaluation code, collectors, BFF, policies, tests) plus the live
runtime identity (BFF image, OPA policy hashes per cluster). Refuses to overwrite. The LAST freeze written before collection starts is the
authoritative one; any later change to a listed file must produce a new freeze and be disclosed.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FILES = [
    # design and pre-registration
    'docs/PREREGISTRATION-B-AUTHZ-2026-11-17.md', 'docs/PREREGISTRATION-B-AUTHZ-ADDENDUM-REGIME3-2026-11-17.md',
    'docs/PHU-LUC-DIEU-CHINH-DE-CUONG-2026-11-17.md', 'docs/CAMPAIGN-DESIGN-V5-2026-11-17.md',
    'docs/CAMPAIGN-BACKGROUND-RUNNER-2026-11-17.md', 'docs/B-AUTHZ-BOLA-2026-11-16.md', 'docs/CAMPAIGN-EVALUATION-BUNDLE-V7.json', 'docs/CAMPAIGN-V7-PLAN-DRAFT.md',
    # evaluation code
    'ml/bola_experiment.py', 'ml/object_authz_features.py', 'ml/object_authz_experiment.py', 'ml/authz_evidence_quality.py',
    'ml/policy_mining_features.py', 'ml/campaign_eligibility.py', 'ml/features_v2.py', 'ml/ab_features.py',
    'ml/feature_contract.py', 'ml/http_experiment_data.py', 'ml/confirmation_executor.py', 'ml/confirmation_plan.py',
    'ml/loki_export_verified.py', 'ml/verified_collection.py',
    # collection code
    'tests/campaign_plan_v7.py', 'tests/campaign_adapter_v7.py', 'tests/campaign_background_v7.py', 'tests/campaign_chunks_v7.py',
    'ml/zt_features.py', 'ml/object_authz_features_v6.py', 'ml/reexport_identity_v6.py', 'v6/opa/object_authz_v6.rego',
    'v6/opa/object_authz_v6_crosscloud.rego', 'v6/merge_os_data.py',
    'tests/thesis_collection_v5.py', 'tests/thesis_collection_v4.py', 'tests/matched_bola_v2.py', 'tests/matched_bola_v3.py',
    'tests/pair_session_collector.py', 'tests/collection_runtime.py', 'tests/audit_thesis_dataset.py',
    # enforcement and attribution
    'services/bff/main.py', 'services/bff/object_authz.py', 'opa/crapi-policies/zta_crapi.rego',
    'opa/crapi-policies/crosscloud_crapi.rego', 'opa/crapi-policies/service_acl.rego',
    # tests that guard the above
    'tests/test_campaign_plan_v7.py', 'tests/test_campaign_adapter_v7.py', 'tests/test_campaign_background_v7.py',
    'tests/test_campaign_chunks_v7.py', 'tests/test_zt_features.py', 'tests/test_campaign_eligibility.py', 'tests/test_policy_mining_features.py',
    'tests/test_authz_evidence_quality.py', 'tests/test_regime3_evaluate_smoke.py', 'tests/test_authz_quality_evaluate_smoke.py',
    'tests/test_object_authz.py', 'tests/test_object_authz_features.py', 'tests/test_object_authz_experiment.py',
    'tests/test_campaign_export_proxy_lines.py', 'tests/freeze_b_authz.py', 'scripts/launch_campaign_v7.sh',
]


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def kubectl(*args):
    return subprocess.run(['kubectl', *args], capture_output=True, text=True, timeout=60).stdout.strip()


def runtime():
    out = dict(taken_at=time.time())
    out['bff_image'] = kubectl('--context', 'ctx-aws', '-n', 'crapi', 'get', 'deploy', 'bff', '-o',
                               'jsonpath={.spec.template.spec.containers[0].image}')
    for ctx in ('ctx-aws', 'ctx-openstack'):
        raw = kubectl('--context', ctx, '-n', 'crapi', 'get', 'cm', 'opa-policies-crapi', '-o', 'json')
        data = json.loads(raw).get('data', {}) if raw else {}
        out['opa_policies_' + ctx] = {k: hashlib.sha256(v.encode()).hexdigest() for k, v in sorted(data.items())}
    return out


def freeze(out):
    out = Path(out)
    manifest, meta = Path(str(out) + '.sha256'), Path(str(out) + '.runtime.json')
    if manifest.exists() or meta.exists():
        raise SystemExit('Preserve previous freeze; choose a new name')
    missing = [f for f in FILES if not (ROOT / f).is_file()]
    if missing:
        raise SystemExit('Listed files missing: ' + ', '.join(missing))
    manifest.write_text(''.join('%s  %s\n' % (sha(ROOT / f), f) for f in FILES))
    meta.write_text(json.dumps(runtime(), indent=2) + '\n')
    print('froze', len(FILES), 'files ->', manifest.name, '+', meta.name)


def verify(manifest):
    bad = []
    for line in Path(manifest).read_text().splitlines():
        digest, _, name = line.partition('  ')
        if not (ROOT / name).is_file() or sha(ROOT / name) != digest:
            bad.append(name)
    print('mismatch:', bad or 'none')
    return not bad


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='cmd', required=True)
    f = sub.add_parser('freeze'); f.add_argument('--out', required=True)
    v = sub.add_parser('verify'); v.add_argument('--manifest', required=True)
    a = p.parse_args()
    if a.cmd == 'freeze':
        freeze(a.out)
    else:
        sys.exit(0 if verify(a.manifest) else 1)
