#!/usr/bin/env python3
"""Consolidated pre-collection freeze for campaign v8 = the v7 list (minus the v7 launcher) + every v8 file.

  python3 tests/freeze_campaign_v8.py freeze --out docs/FREEZE-V8-<stamp>     # writes <out>.sha256 and <out>.runtime.json
  python3 tests/freeze_campaign_v8.py verify --manifest docs/FREEZE-V8-<stamp>.sha256
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import freeze_campaign_v7 as base

V8_FILES = [
    'docs/DATASET-SCHEMA-V8.md',
    'ml/dataset_inventory.py',
    'tests/collection_runtime_v8.py', 'tests/campaign_chunks_v8.py', 'tests/campaign_background_v8.py', 'tests/campaign_probes_v8.py',
    'tests/test_collection_runtime_v8.py', 'tests/test_campaign_chunks_v8.py', 'tests/test_campaign_probes_v8.py',
    'tests/test_freeze_campaign_v8.py', 'tests/freeze_campaign_v8.py',
    'tests/k8s_events_v8.py', 'tests/test_k8s_events_v8.py',
    'ml/dataset_readiness.py', 'tests/test_dataset_readiness.py',
    'scripts/launch_campaign_v8.sh', 'scripts/pf_watchdog_v8.sh',
]
FILES = [f for f in base.FILES if f != 'scripts/launch_campaign_v7.sh'] + V8_FILES
verify = base.verify


def freeze(out):
    base.FILES = FILES            # base.freeze() reads its module-level FILES
    base.freeze(out)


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
