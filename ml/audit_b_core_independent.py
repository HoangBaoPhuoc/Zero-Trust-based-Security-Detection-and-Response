#!/usr/bin/env python3
"""Differential audit: recompute B_CORE columns from RAW OPA decision logs and compare with the pipeline table.

Independent of `feature_contract`/`ab_features` window code (own parsing, grouping, dedup and arithmetic); only
the JWT/cookie decoding helpers are shared. Checks the history-free columns: b_n_dst, b_n_pair, b_pdp_deny_count,
b_pdp_deny_rate, b_xcloud_ratio. (b_pair_new_entity / b_xcloud_pair_new_entity need cross-chunk history and are
not re-derived here.) A mismatch means a computation bug; zero mismatches means the columns are what they claim.
"""
import argparse
import bisect
import collections
import glob
import json
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
import features_v2 as fv

COLUMNS = ['b_n_dst', 'b_n_pair', 'b_pdp_deny_count', 'b_pdp_deny_rate', 'b_xcloud_ratio']


def cloud(principal):
    parts = principal.split('/')
    return parts[3] if principal.startswith('spiffe://') and len(parts) > 4 else ''


def load_hops(raw):
    sid = fv.gate.build_sid_map([raw])
    hops, rid_user = [], {}
    for line in fv.gate._open_any(fv.gate._stream_path(raw, 'opa')):
        record = json.loads(line)
        attrs = (fv.gate._body(record).get('input') or {}).get('attributes') or {}
        if not attrs:
            continue
        headers = ((attrs.get('request') or {}).get('http') or {}).get('headers') or {}
        src = (attrs.get('source') or {}).get('principal') or ''
        dst = (attrs.get('destination') or {}).get('principal') or ''
        result = fv.gate._body(record).get('result')
        user = next((u for u in (fv.jwt_user(headers.get(k, '')) for k in ('x-access-token', 'authorization')) if u), '')
        if not user and headers.get('cookie'):
            user = sid.get(fv.gate._decode_sid(headers['cookie']) or '', '')
        rid = headers.get('x-request-id', '')
        if user and rid:
            rid_user[rid] = user
        hops.append((int(record['ts_ns'])/1e9, rid, user, src, dst, result if isinstance(result, bool) else None))
    by_user = collections.defaultdict(list)
    for ts, rid, user, src, dst, result in hops:
        who = user or rid_user.get(rid, '')
        if who and src.startswith('spiffe://') and dst.startswith('spiffe://'):
            by_user[who].append((ts, src, dst, result, rid))
    return {u: sorted(v) for u, v in by_user.items()}


def recompute(events, start, end):
    times = [e[0] for e in events]
    window = events[bisect.bisect_left(times, start):bisect.bisect_left(times, end)]
    unique = {}
    for e in window:                                   # one record per (request, source, destination)
        unique.setdefault((e[4], e[1], e[2]), e)
    window = list(unique.values())
    decided = [e for e in window if e[3] is not None]
    denies = sum(e[3] is False for e in decided)
    known = [e for e in window if cloud(e[1]) and cloud(e[2])]
    return dict(b_n_dst=len({e[2] for e in window}), b_n_pair=len({(e[1], e[2]) for e in window}),
                b_pdp_deny_count=denies, b_pdp_deny_rate=denies/len(decided) if decided else float('nan'),
                b_xcloud_ratio=sum(cloud(e[1]) != cloud(e[2]) for e in known)/len(known) if known else float('nan'))


def audit(raw, table, sample=4000, seed=1):
    by_user = load_hops(raw)
    frame = pd.read_csv(table)
    frame = frame[frame.entity.isin(by_user)]
    mismatches, examples, compared = collections.Counter(), [], 0
    for row in frame.sample(min(len(frame), sample), random_state=seed).itertuples():
        mine = recompute(by_user[row.entity], row.window_start, row.window_end)
        compared += 1
        for column, value in mine.items():
            theirs = getattr(row, column)
            if not ((value != value and theirs != theirs) or abs(float(value)-float(theirs)) < 1e-9):
                mismatches[column] += 1
                if len(examples) < 5:
                    examples.append((row.entity, row.window_start, column, value, theirs))
    return dict(raw=str(raw), table=str(table), windows_compared=compared, mismatches=dict(mismatches),
                examples=examples, columns=COLUMNS, passed=not mismatches)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw', default=sorted(glob.glob('results/final/chunks/c0021*'))[0])
    p.add_argument('--table', default=sorted(glob.glob('results/ab-development-20261114/features/c0021*'))[0])
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    result = audit(a.raw, a.table)
    a.out.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
