#!/usr/bin/env python3
"""Identity-preserving re-export (see reexport_identity_v5) for v6 data, where the PDP decision `result` is an object.

On top of the v5 behaviour (user kept as an identity-only stub, real credentials dropped), a decision-log body whose
`result` is `{"allowed": b, "object_*": ...}` is rewritten to `result = b` plus `object_authz_v6`, so the existing
parsers that expect a boolean keep working and `object_authz_features_v6` can read the PDP's object verdict.
"""
import argparse
import json
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import object_authz_features_v6 as v6  # noqa: E402
import reexport_identity_v5 as base  # noqa: E402

chunks = base.chunks


def _walk(value):
    if isinstance(value, list):
        return [_walk(item) for item in value]
    if isinstance(value, dict):
        out = {key: _walk(item) for key, item in value.items()}
        return v6.flatten_decision(out)
    return value


def scrub_v6(value):
    return base.scrub_keep_user(_walk(value))


def reexport(loki, chunk_dir, out_dir):
    audit = json.loads((Path(chunk_dir) / 'export-audit.json').read_text())
    start, end = audit['start_ns'] / 1e9, audit['end_ns'] / 1e9
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise SystemExit(f'refusing to overwrite {out_dir}')
    with patch.object(chunks, 'scrub', scrub_v6):
        return chunks.safe_export(loki, start, end, out_dir)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--loki', default='http://localhost:13100')
    p.add_argument('--chunk', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(reexport(a.loki, a.chunk, a.out), default=str)[:800])
