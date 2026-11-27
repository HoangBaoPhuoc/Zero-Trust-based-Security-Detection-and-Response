#!/usr/bin/env python3
"""Workload-entity B (proposal: entity = user OR workload). Development diagnostic only.

The main pipeline keeps user-attributed events and drops workload entities, so east-west hops
(community->identity, workshop->identity) never reach B. Here every OPA hop - whether or not a user
could be attributed - belongs to the workload that is its SOURCE principal. For each workload and each
300 s / 60 s window we compute the original B columns (distinct destinations, pairs, PDP deny,
cross-cloud ratio) plus hop volume, and test whether they separate windows that contain an
attack-origin request from windows with no attack activity.

Attack origin = a user Envoy request inside a BOLA run that matches the ledger's behavioural signature
(`gate.is_attack_event`); a hop is attack-origin only when it carries that exact request ID. East-west
children carry their own IDs and are never attributed by time proximity. Labels are never features.
"""
import argparse
from collections import defaultdict
import glob
import gzip
import json
import math
from multiprocessing import Pool
from pathlib import Path
import sys

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tests'))
import ab_features as ab
import features_v2 as fv

SOURCES = ('bff', 'waf', 'edge-gateway', 'crapi-community', 'crapi-workshop', 'crapi-identity')
FEATURES = ['n_hops', 'b_n_dst', 'b_n_pair', 'b_pdp_deny_count', 'b_pdp_deny_rate', 'b_xcloud_ratio']


def collect(task):
    raw, runs_file, out = task
    raw, out = Path(raw), Path(out)
    target = out/(raw.name+'.json.gz')
    if target.exists():
        return str(target)
    index = fv.RunIndex(fv.gate.load_runs(runs_file))
    sid_map = fv.gate.build_sid_map([str(raw)])
    trace_user, _ = ab.identity_map(raw, sid_map)
    hops, attack = [], {}
    for e in fv.iter_events(str(raw), sid_map, trace_user):
        if e['stream'] == 'opa' and ab.pair(e):
            src, dst = ab.pair(e)
            hops.append([e['ts'], src, dst, e.get('decision'), e.get('req_id') or ''])
        elif e['stream'] == 'envoy' and e['entity_type'] == 'user' and e.get('req_id'):
            for run in index.overlapping(e['entity'], e['ts'], e['ts']):
                if (run['class'] == 'attack' and fv.gate._norm_scenario(run.get('scenario', '')) == 'bola'
                        and run['t0'] <= e['ts'] <= run['t1'] and fv.gate.is_attack_event(e, run)):
                    attack[e['req_id']] = run.get('variant_group', '')
    out.mkdir(parents=True, exist_ok=True)
    with gzip.open(str(target)+'.tmp', 'wt') as file:
        json.dump(dict(hops=hops, attack=attack), file)
    Path(str(target)+'.tmp').replace(target)
    return str(target)


def short(principal):
    return principal.rstrip('/').rsplit('/', 1)[-1]


def window_stats(hops):
    """B_CORE-style columns over a set of hops [ts, src, dst, decision, req_id]."""
    pairs = {(h[1], h[2]) for h in hops}
    decided = [h for h in hops if isinstance(h[3], bool)]
    known = [(h[1], h[2]) for h in hops if ab.cloud(h[1]) and ab.cloud(h[2])]
    denies = sum(h[3] is False for h in decided)
    return dict(n_hops=len(hops), b_n_dst=len({h[2] for h in hops}), b_n_pair=len(pairs),
                b_pdp_deny_count=denies, b_pdp_deny_rate=denies/len(decided) if decided else 0.,
                b_xcloud_ratio=sum(ab.cross(p) for p in known)/len(known) if known else 0.)


def build(cache_files, runs_file):
    """One row per (source workload, 300 s window): stats, label, variant."""
    spans = [(r['t0'], r['t1']) for r in fv.gate.load_runs(runs_file) if r['class'] == 'attack']
    rows = []
    for path in cache_files:
        with gzip.open(path, 'rt') as file:
            data = json.load(file)
        attack, hops = data['attack'], data['hops']
        if not hops:
            continue
        by_src = defaultdict(list)
        for hop in hops:
            by_src[short(hop[1])].append(hop)
        lo, hi = min(h[0] for h in hops), max(h[0] for h in hops)
        for src in SOURCES:
            items = sorted(by_src.get(src, []))
            times = [h[0] for h in items]
            import bisect
            for end in range(int(math.ceil((lo+300)/60)*60), int(hi)+1, 60):
                start = end-300
                window = items[bisect.bisect_left(times, start):bisect.bisect_left(times, end)]
                if not window:
                    continue
                hits = [attack[h[4]] for h in window if h[4] in attack]
                if hits:
                    label, variant = 1, hits[0]
                elif any(a < end and b > start for a, b in spans):
                    continue                    # attack in progress but not at this hop: excluded, never negative
                else:
                    label, variant = 0, ''
                rows.append(dict(chunk=Path(path).name[:5], source=src, window_start=start, y=label,
                                 slow=variant.startswith('holdout'), **window_stats(window)))
    return rows


def separation(rows):
    """Per source workload: single-feature AUC / PR-AUC (orientation-free) and distinct-value counts."""
    out = {}
    for src in SOURCES:
        part = [r for r in rows if r['source'] == src]
        y = np.array([r['y'] for r in part])
        if y.sum() < 5 or (1-y).sum() < 5:
            out[src] = dict(windows=len(part), positives=int(y.sum()), note='too few positives/negatives')
            continue
        entry = dict(windows=len(part), positives=int(y.sum()), base_rate=round(float(y.mean()), 4))
        for f in FEATURES:
            x = np.array([r[f] for r in part], float)
            if len(np.unique(x)) < 2:
                entry[f] = 'constant'
                continue
            auc = roc_auc_score(y, x)
            entry[f] = dict(auc=round(float(max(auc, 1-auc)), 3), distinct=int(len(np.unique(x))),
                            pr_auc=round(float(max(average_precision_score(y, x), average_precision_score(y, -x))), 3))
        out[src] = entry
    return out


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--chunks', default='results/final/chunks/c00*'); p.add_argument('--runs', default='tests/runs.jsonl')
    p.add_argument('--cache', required=True); p.add_argument('--out', required=True)
    p.add_argument('--first', default='c0019'); p.add_argument('--last', default='c0022'); p.add_argument('--workers', type=int, default=2)
    a = p.parse_args()
    paths = [x for x in sorted(glob.glob(a.chunks)) if Path(x).is_dir() and a.first <= Path(x).name[:5] <= a.last]
    with Pool(a.workers) as pool:
        files = list(pool.imap_unordered(collect, [(x, a.runs, a.cache) for x in paths]))
    rows = build(sorted(files), a.runs)
    result = dict(role='workload_entity_B_diagnostic_not_confirmation', chunks=[Path(x).name for x in paths],
                  windows=len(rows), positives=sum(r['y'] for r in rows), by_source=separation(rows),
                  limits='Windows with attack activity but no attack-origin hop at the source are excluded; '
                         'single-feature separation on development chunks, historical holdouts already inspected.')
    Path(a.out).write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))
