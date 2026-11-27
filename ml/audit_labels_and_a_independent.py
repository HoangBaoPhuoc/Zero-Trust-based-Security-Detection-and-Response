#!/usr/bin/env python3
"""Differential audit of window LABELS and the A columns n_req / pct_4xx against RAW logs and the run ledger.

Independent of `RunIndex`, `label_window`, `window_features` and the event cache: it re-reads the Envoy and OPA
raw streams, re-derives which user issued each request (JWT/cookie on any OPA hop sharing the request ID), re-reads
tests/runs.jsonl as plain JSON, and recomputes (a) whether each window holds a BOLA attack-origin request,
(b) n_req (distinct request/method/path) and pct_4xx. Reports label disagreements in BOTH directions: an attack
window labelled benign would silently hide positives, a benign window labelled attack would invent them.
"""
import argparse
import bisect
import collections
import datetime
import glob
import json
import re
import sys
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
import features_v2 as fv

UUID = re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')


def epoch(value):
    return datetime.datetime.fromisoformat(value.replace('Z', '+00:00')).timestamp()


def bola_runs(path):
    runs = collections.defaultdict(list)
    for line in open(path):
        if not line.strip():
            continue
        d = json.loads(line)
        name = str(d.get('scenario', '')).strip()
        name = name[6:] if name.startswith('crapi_') else name
        name = name[:-3] if name.endswith('.sh') else name
        if d.get('class') == 'attack' and name == 'bola' and d.get('status') != 'aborted' and 't_start' in d and 't_end' in d:
            runs[str(d.get('target_entity', ''))].append(
                (epoch(d['t_start']), epoch(d['t_end']), {v.lower() for v in d.get('victims_used') or []}))
    return runs


def load_requests(raw):
    """User per request ID from OPA hops, then the user's Envoy requests (ts, rid, method, path, code)."""
    sid = fv.gate.build_sid_map([raw])
    rid_user = {}
    for line in fv.gate._open_any(fv.gate._stream_path(raw, 'opa')):
        attrs = (fv.gate._body(json.loads(line)).get('input') or {}).get('attributes') or {}
        headers = ((attrs.get('request') or {}).get('http') or {}).get('headers') or {}
        user = next((u for u in (fv.jwt_user(headers.get(k, '')) for k in ('x-access-token', 'authorization')) if u), '')
        if not user and headers.get('cookie'):
            user = sid.get(fv.gate._decode_sid(headers['cookie']) or '', '')
        if user and headers.get('x-request-id'):
            rid_user[headers['x-request-id']] = user
    by_user = collections.defaultdict(list)
    for line in fv.gate._open_any(fv.gate._stream_path(raw, 'envoy')):
        record = json.loads(line)
        body = fv.gate._body(record)
        rid = body.get('trace_id', '')
        user = rid_user.get(rid, '')
        if user and body.get('path'):
            by_user[user].append((int(record['ts_ns'])/1e9, rid, body.get('method', ''), body['path'],
                                  str(body.get('response_code', ''))))
    return {u: sorted(v) for u, v in by_user.items()}


def is_attack(event, runs):
    ts, path = event[0], event[3]
    if '/location' not in path:
        return False
    ids = {i.lower() for i in UUID.findall(path)}
    return any(t0 <= ts <= t1 and (not victims or ids & victims) for t0, t1, victims in runs)


def audit(raw, table, runs_file, sample=6000, seed=2):
    requests, runs = load_requests(raw), bola_runs(runs_file)
    frame = pd.read_csv(table)
    frame = frame[frame.entity.isin(requests)]
    frame = frame.sample(min(len(frame), sample), random_state=seed)
    confusion, a_bad, a_n, examples = collections.Counter(), collections.Counter(), 0, []
    for row in frame.itertuples():
        events = requests[row.entity]
        times = [e[0] for e in events]
        window = events[bisect.bisect_left(times, row.window_start):bisect.bisect_left(times, row.window_end)]
        mine = any(is_attack(e, runs.get(row.entity, [])) for e in window)
        theirs = row.label == 'attack' and str(row.scenario) == 'bola'
        confusion[(('table_attack' if theirs else 'table_other'), ('mine_attack' if mine else 'mine_none'))] += 1
        if mine != theirs and row.label != 'attack_idle' and len(examples) < 6:
            examples.append((row.entity, row.window_start, row.label, mine))
        # Per-window dedup. The pipeline instead counts each (request, method, path) ONCE at its earliest record, so a
        # request whose Envoy records straddle a window boundary is +1 here: expected, documented, <1% of windows.
        unique = {(e[1], e[2], e[3]): e for e in window}
        codes = [e[4] for e in unique.values() if e[4].isdigit() and 100 <= int(e[4]) <= 599]
        a_n += 1
        if len(unique) != row.n_req:
            a_bad['n_req'] += 1
        p4 = sum(c.startswith('4') for c in codes)/len(codes) if codes else 0.0
        if abs(p4-row.pct_4xx) > 1e-9:
            a_bad['pct_4xx'] += 1
    return dict(raw=str(raw), windows=int(len(frame)), label_confusion={f'{a}|{b}': n for (a, b), n in confusion.items()},
                a_columns_compared=a_n, a_mismatches=dict(a_bad), examples=examples,
                note='table_attack = label attack with scenario bola; attack_idle windows are excluded by the pipeline and '
                     'are expected to appear as table_other with mine_attack when the attacker call falls outside the run.')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw', default=sorted(glob.glob('results/final/chunks/c0021*'))[0])
    p.add_argument('--table', default=sorted(glob.glob('results/ab-development-20261114/features/c0021*'))[0])
    p.add_argument('--runs', default='tests/runs.jsonl'); p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    result = audit(a.raw, a.table, a.runs)
    a.out.write_text(json.dumps(result, indent=2, default=str))
    print(json.dumps(result, indent=2, default=str))
