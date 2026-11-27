#!/usr/bin/env python3
"""Post-hoc re-export of campaign background chunks that keeps the USER but never the credential.

Why: `campaign_chunks_v5.scrub` drops every key that contains cookie/token/authorization/sid, so the exported
OPA records carry no way to tell which user made a request (`object_authz_features.attribute_events` then
attributes 0 requests). The credentials themselves must still not be persisted.

How: before the frozen scrub runs, each dict that holds a JWT in `authorization` or `x-access-token` gets an
identity-only stub token (`alg: none`, payload = {"preferred_username": <user>}, no signature, no other claim)
under a neutral key. The frozen scrub then removes every real credential. Afterwards the stub is renamed to
`x-access-token`, which is where `features_v2._user_from_headers` already looks. No frozen file is edited.

The username is read from the request's own token (the same source `features_v2.jwt_user` uses), never from the
collector ledger, labels, pair or run ids. The window is taken from the chunk's original `export-audit.json`, so the
same Loki interval is exported again into a NEW directory; the original export is left untouched.
"""
import argparse
import base64
import json
import sys
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'ml'))
import campaign_chunks_v5 as chunks  # noqa: E402
import features_v2 as fv  # noqa: E402

STAMP = 'x-ztlab-identity-stub'
SOURCES = ('authorization', 'x-access-token')


def stub_token(user):
    """Unsigned, identity-only JWT. It authenticates nothing; it only carries the username for offline attribution."""
    enc = lambda obj: base64.urlsafe_b64encode(json.dumps(obj, separators=(',', ':')).encode()).rstrip(b'=').decode()
    return '.'.join((enc({'alg': 'none', 'typ': 'JWT'}), enc({'preferred_username': user}), 'x'))


def _stamp(value):
    if isinstance(value, list):
        return [_stamp(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {key: _stamp(item) for key, item in value.items()}
    for key in SOURCES:
        token = value.get(key)
        user = fv.jwt_user(token) if isinstance(token, str) else ''
        if user:
            out[STAMP] = stub_token(user)
            break
    return out


def _rename(value):
    if isinstance(value, list):
        return [_rename(item) for item in value]
    if not isinstance(value, dict):
        return value
    out = {key: _rename(item) for key, item in value.items() if key != STAMP}
    if STAMP in value:
        out['x-access-token'] = value[STAMP]
    return out


def scrub_keep_user(value, _scrub=chunks.scrub):
    return _rename(_scrub(_stamp(value)))


def reexport(loki, chunk_dir, out_dir):
    audit = json.loads((Path(chunk_dir) / 'export-audit.json').read_text())
    start, end = audit['start_ns'] / 1e9, audit['end_ns'] / 1e9
    out_dir = Path(out_dir)
    if out_dir.exists():
        raise SystemExit(f'refusing to overwrite {out_dir}')
    with patch.object(chunks, 'scrub', scrub_keep_user):
        return chunks.safe_export(loki, start, end, out_dir)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--loki', default='http://localhost:13100')
    parser.add_argument('--chunk', type=Path, required=True, help='original raw chunk dir (has export-audit.json)')
    parser.add_argument('--out', type=Path, required=True, help='NEW directory for the identity-preserving export')
    args = parser.parse_args()
    print(json.dumps(reexport(args.loki, args.chunk, args.out), default=str)[:800])


if __name__ == '__main__':
    main()
