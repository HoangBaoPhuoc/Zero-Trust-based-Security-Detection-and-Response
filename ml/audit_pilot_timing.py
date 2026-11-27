#!/usr/bin/env python3
"""Offline timing sensitivity audit; never changes original features or trains.

Anchoring OPA to HTTP is a retrospective counterfactual, not an online feature
recipe: a deployable version needs an explicit equal observation deadline.
"""
import argparse
from collections import defaultdict
import json
from pathlib import Path

import pandas as pd
import ab_features as ab
import b_observability_gate as gate
import feature_contract as contract


def align(events, maximum_lag=5):
    http = defaultdict(list)
    for e in events:
        if e['stream'] == 'envoy':
            http[e['entity'], e['req_id'], e['method'], e['path']].append(e['ts'])
    output = []
    counts = defaultdict(int)
    for e in events:
        item = dict(e)
        if e['stream'] == 'opa':
            times = http[e['entity'], e['req_id'], e['method'], e['path']]
            if len(times) == 1 and abs(e['ts'] - times[0]) <= maximum_lag:
                item['ts'] = times[0]
                counts['anchored_opa'] += 1
            else:
                counts['unmatched_or_late_opa'] += 1
        output.append(item)
    return sorted(output, key=lambda e: e['ts']), dict(counts)


def recompute(frame, events):
    by = defaultdict(list)
    for e in events:
        by[e['entity']].append(e)
    histories = ab.History()
    timelines = {entity: ab.Timeline(entity, seq, histories) for entity, seq in by.items()}
    output = frame.copy()
    for index, row in frame.iterrows():
        if row.entity not in timelines:
            raise ValueError('Missing entity timeline')
        timeline = timelines[row.entity]
        values = contract.window_features(timeline, timeline.window(row.window_start, row.window_end),
                                          row.window_start, row.window_end)
        for col in ab.B_CORE:
            output.loc[index, col] = values[col]
    return output


def audit(pilot, out):
    if out.exists():
        raise ValueError('Preserve previous timing audit')
    tables = list((pilot/'dataset/features').glob('*.csv.gz'))
    caches = list((pilot/'dataset/events').glob('*.jsonl.gz'))
    if len(tables) != 1 or len(caches) != 1:
        raise ValueError('Audit requires one complete pilot chunk')
    frame = pd.read_csv(tables[0])
    events = list(ab.read_cache(caches[0]))
    reproduced = recompute(frame, events)
    for col in ab.B_CORE:
        a, b = frame[col], reproduced[col]
        if not ((a-b).abs().lt(1e-8) | (a.isna() & b.isna())).all():
            raise ValueError('Original B features do not reproduce: '+col)
    anchored, counts = align(events)
    control = recompute(frame, anchored)
    plan = json.loads((pilot/'traffic/plan.json').read_text())
    before, after = gate.audit(frame, plan), gate.audit(control, plan)
    changes = []
    eligible = frame[(frame.hist_sec >= 1800) & frame.label.isin(['attack', 'benign'])]
    for index, row in eligible.iterrows():
        cols = [c for c in ab.B_CORE if gate.signature([row[c]]) != gate.signature([control.loc[index, c]])]
        if not cols:
            continue
        ev = [e for e in events if e['entity'] == row.entity and
              row.window_start-5 <= e['ts'] <= row.window_end+5]
        changed_ids = {e['req_id'] for e in ev if e['stream']=='opa' and any(
            h['stream']=='envoy' and h['entity']==e['entity'] and h['req_id']==e['req_id'] and
            h['method']==e['method'] and h['path']==e['path'] and abs(e['ts']-h['ts'])<=5 and
            (row.window_start<=h['ts']<row.window_end)!=(row.window_start<=e['ts']<row.window_end)
            for h in ev)}
        changes.append(dict(entity=row.entity, run_id=row.run_id, label=row.label,
                            window_start=int(row.window_start), window_end=int(row.window_end),
                            columns=cols, before={c:float(row[c]) for c in cols},
                            anchored={c:float(control.loc[index,c]) for c in cols},
                            boundary_request_ids=sorted(changed_ids)))
    result = dict(role='post_hoc_development_timing_sensitivity_not_confirmation',
                  original_B_reproduced=True, alignment=counts,
                  original=before, HTTP_anchored_counterfactual=after,
                  changed_eligible_windows=changes,
                  limits='Uses only exact entity/request/method/path joins within 5s. No labels used to align. Retrospective OPA anchoring is not a causal online pipeline and is never substituted into the original dataset.',
                  input_sha256={str(p):ab.sha256(p) for p in [*tables,*caches,pilot/'traffic/plan.json',Path(__file__)]})
    out.mkdir(parents=True)
    (out/'audit.json').write_text(json.dumps(result, indent=2))
    return result


if __name__ == '__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pilot',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args();r=audit(a.pilot,a.out)
    print(json.dumps(dict(original_pairs_with_B_difference=r['original']['pairs_with_B_distribution_difference'],
                         anchored_pairs_with_B_difference=r['HTTP_anchored_counterfactual']['pairs_with_B_distribution_difference'],
                         changed_windows=len(r['changed_eligible_windows']),alignment=r['alignment']),indent=2))
