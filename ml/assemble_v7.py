#!/usr/bin/env python3
"""Assemble the v7 (time-split, single campaign, v6 PDP) window tables: v5 assembler + `zt_*` columns (ml/zt_features.py). This is DATA PREPARATION, not an evaluation.

Inputs (all produced by the campaign, nothing else is read):
  bg/chunks.jsonl, bg/raw-identity/<chunk>/   identity-preserving exports (ml/reexport_identity_v5.py)
  adapter/episodes.jsonl                      verified attack units (used ONLY to label windows, never as a feature)
  plan.json                                   frozen schedule -> time blocks
Steps: label ledger -> ab_features extract/build (A, B_CORE, QA) -> HTTP controls (A_strong) -> `oa_*` (B_authz)
-> `pm_*` (regime 3) -> split by the frozen blocks (rounds 0-3 fit, 4 calibration, 5 test_seen, 6-10 test_unseen).

Labels, run/unit ids and pair ids never enter a model column; they are metadata, exactly as in the earlier pipeline.
Windows that fall in a buffer gap between blocks are dropped, so each partition keeps >= `buffer_seconds` from the previous one.
Outputs go to a NEW directory (refuses to overwrite). Evaluation is a separate, one-shot step (see authz_evidence_quality,
policy_mining_features.evaluate) and must not be run on partial data.
"""
import argparse
import datetime as dt
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import pandas as pd

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'services' / 'bff'))
import ab_features as ab  # noqa: E402
import feature_contract as fc  # noqa: E402
import http_experiment_data as data  # noqa: E402
import object_authz_features as oaf  # noqa: E402
import object_authz_features_v6 as oaf_v6  # noqa: E402
import policy_mining_features as pm  # noqa: E402
import zt_events_v7  # noqa: E402
import zt_features  # noqa: E402

PARTITIONS = ('fit', 'calibration', 'test_seen', 'test_unseen')
BLOCK_ROUNDS = {'fit': (0, 3), 'calibration': (4, 4), 'test_seen': (5, 5), 'test_unseen': (6, 10)}
UNITS_PER_ROUND = 12


def iso(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def block_bounds(plan, buffer_seconds, margin=300):
    """(window_start >=, window_end <=) per partition, from the frozen unit schedule. None = open end."""
    units = plan['attack_units']
    if len(units) % UNITS_PER_ROUND:
        raise ValueError('Unexpected number of attack units')
    end_of = lambda r: units[(r + 1) * UNITS_PER_ROUND - 1]['end']
    out, previous_end = {}, None
    for name, (first, last) in BLOCK_ROUNDS.items():
        lo = None if previous_end is None else previous_end + buffer_seconds + margin
        hi = end_of(last) if last < 10 else None
        out[name] = (lo, hi)
        previous_end = end_of(last)
    return out


def assign(frame, bounds):
    part = pd.Series('', index=frame.index, dtype=object)
    for name, (lo, hi) in bounds.items():
        mask = pd.Series(True, index=frame.index)
        if lo is not None:
            mask &= frame.window_start >= lo
        if hi is not None:
            mask &= frame.window_end <= hi
        part[mask & part.eq('')] = name
    return part


def write_runs(campaign, out):
    bg, rows = campaign / 'bg', []
    for line in (bg / 'chunks.jsonl').read_text().splitlines():
        row = json.loads(line)
        if row.get('status') == 'valid':
            rows.append({k: row[k] for k in ('chunk_id', 't_start', 't_end', 'status')})
    for line in (campaign / 'adapter' / 'episodes.jsonl').read_text().splitlines():
        e = json.loads(line)
        if e.get('status') != 'verified':
            continue
        rows.append({'run_id': e['unit_id'], 'scenario': 'bola', 'variant_group': e['variant_group'], 'class': 'attack',
                     'target_entity': e['actor'], 't_start': iso(int(e['start'])), 't_end': iso(int(e['end']) + 1),
                     'status': 'attack'})
    out.write_text(''.join(json.dumps(r) + '\n' for r in rows))
    return rows


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--campaign', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True, help='NEW directory')
    p.add_argument('--buffer-seconds', type=int, default=7500)
    p.add_argument('--object-source', choices=('v5', 'v6'), default='v6',
                   help='v5: attribute set by the BFF (header); v6: verdict computed by the PDP (decision log result)')
    a = p.parse_args()
    if a.out.exists():
        raise SystemExit(f'refusing to overwrite {a.out}')
    campaign, out = a.campaign, a.out
    out.mkdir(parents=True)
    plan = json.loads((campaign / 'plan.json').read_text())
    runs = out / 'runs.jsonl'
    ledger = write_runs(campaign, runs)
    valid = [r['chunk_id'] for r in ledger if 'chunk_id' in r]
    raw_dirs = [campaign / 'bg' / 'raw-identity' / c for c in valid]
    missing = [str(d) for d in raw_dirs if not (d / 'export-audit.json').exists()]
    if missing:
        raise SystemExit('identity-preserving export missing (run ml/reexport_identity_all_v5.py): ' + ', '.join(missing))

    cache = out / 'cache'
    for d in raw_dirs:
        ab.extract_one((str(d), str(cache)))
    ab.build(cache, runs, out / 'ab', 'c9999')

    frame = pd.concat([pd.read_csv(f, keep_default_na=False, na_values=['nan', 'NaN'])
                       for f in sorted((out / 'ab').glob('*.csv.gz'))], ignore_index=True)
    for col in ('run_id', 'scenario', 'variant_group'):
        frame[col] = frame[col].astype(object).fillna('').astype(str)

    by, history = defaultdict(list), pm.History()
    for path in sorted(cache.glob('*.jsonl.gz')):
        for event in ab.read_cache(path):
            if event['stream'] == 'envoy':
                by[event['entity']].append(event)
                history.add(event['ts'], event['entity'], event['objs'])
    history.finish()
    from bisect import bisect_left
    by = {e: fc.canonical(v) for e, v in by.items()}
    times = {e: [x['ts'] for x in v] for e, v in by.items()}
    values = []
    for row in frame.itertuples(index=False):
        ev = by.get(row.entity, [])
        t = times.get(row.entity, [])
        values.append(data.controls(ev[bisect_left(t, row.window_start - 7200):bisect_left(t, row.window_end)],
                                    row.window_start, row.window_end))
    frame[data.STRONG] = pd.DataFrame(values, index=frame.index)[data.STRONG]

    events = []
    for d in raw_dirs:
        got, _ = (oaf_v6 if a.object_source == 'v6' else oaf).attribute_events(d)
        events.extend(got)
    events.sort()
    frame = pd.concat([frame, oaf.windows(frame, events)], axis=1)
    zt_events, zt_stats = [], Counter()
    for d in raw_dirs:
        got, st = zt_events_v7.read_chunk(d)
        zt_events.extend(got); zt_stats.update(st)
    frame = pd.concat([frame, zt_features.windows(frame, zt_events)], axis=1)
    frame = pm.add_pm(frame, history)
    frame['pair_id'] = frame.run_id.where(frame.label.eq('attack') | frame.label.eq('attack_idle'), '')

    bounds = block_bounds(plan, a.buffer_seconds)
    frame['partition'] = assign(frame, bounds)
    kept = frame[frame.partition.ne('')].copy()
    keys = ['entity', 'window_start', 'window_end']
    for name in PARTITIONS:
        part = kept[kept.partition.eq(name)]
        part.drop(columns=['partition']).to_csv(out / f'prepared_{name}.csv.gz', index=False)
        part[keys + oaf.COLUMNS].to_csv(out / f'authz_{name}.csv.gz', index=False)
        part[keys + zt_features.COLUMNS].to_csv(out / f'zt_{name}.csv.gz', index=False)
    audit = dict(role='assembly_only_not_an_evaluation', chunks=valid, rows_total=len(frame), rows_kept=len(kept),
                 dropped_in_buffer_gaps=int(frame.partition.eq('').sum()),
                 by_partition_label={n: dict(Counter(kept[kept.partition.eq(n)].label)) for n in PARTITIONS},
                 zt_event_stats=dict(zt_stats), zt_events=len(zt_events),
                 by_partition_variant={n: dict(Counter(kept[kept.partition.eq(n)].variant_group)) for n in PARTITIONS},
                 attack_units_labelled=len({r for r in kept.run_id if r}),
                 bounds={n: list(b) for n, b in bounds.items()}, buffer_seconds=a.buffer_seconds,
                 sources=dict(assembler_sha256=ab.sha256(__file__)),
                 note='Partial data leaves later partitions empty. Do not evaluate until the schedule has finished.')
    (out / 'assemble-audit.json').write_text(json.dumps(audit, indent=2))
    print(json.dumps(audit, indent=2))


if __name__ == '__main__':
    main()
