#!/usr/bin/env python3
"""Feasibility check on the OLD v8 data: leave-one-chunk-out (LOCO), request level and window level (user x 5 min).
Pre-registered: detectors fitted on BENIGN rows of the other chunks only (unsupervised), scored on the held-out chunk.
Feature sets: behaviour_only (no PDP verdict) vs with_pdp (adds foreign_30m, derived from the PDP owner verdict).
Window score = max request score in the window; window is attack if it holds >=1 verified attack request.
"""
import json, collections
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import QuantileTransformer
from sklearn.metrics import roc_auc_score, average_precision_score

OUT = Path(__file__).parent
ROOT = OUT.parent / 'campaign-v8-20261120T0133Z'
BEH = ['uniq_obj_5m', 'uniq_obj_30m', 'newpair_30m', 'other_users_prior']      # bytes dropped: confounded by object kind
PDP = BEH + ['foreign_30m']

df = pd.read_csv(OUT / 'object_requests.csv.gz')
att = {}
for l in open(ROOT / 'adapter' / 'requests.jsonl'):
    r = json.loads(l)
    if r.get('verified_label') == 'attack':
        att[r['request_id']] = r.get('pattern')
df['y'] = df.rid.isin(att).astype(int); df['pattern'] = df.rid.map(att).fillna('')
df['win'] = (df.ts // 300).astype(int)
chunks = sorted(df.chunk.unique())
print('attack requests', int(df.y.sum()), dict(collections.Counter(df[df.y == 1].pattern)), 'per chunk', df.groupby('chunk').y.sum().to_dict())


def fit_score(cols, kind, tr, te):
    qt = QuantileTransformer(n_quantiles=200, output_distribution='uniform').fit(tr[cols])
    a, b = qt.transform(tr[cols]), qt.transform(te[cols])
    if len(a) > 15000:
        a = a[np.random.RandomState(0).choice(len(a), 15000, replace=False)]
    m = IsolationForest(n_estimators=300, random_state=0).fit(a) if kind == 'IForest' else LocalOutlierFactor(n_neighbors=35, novelty=True).fit(a)
    return -m.score_samples(b)


def evaluate(name, d, score, level):
    d = d.assign(s=score)
    if level == 'window':
        g = d.groupby(['user', 'win'])
        d = g.agg(s=('s', 'max'), y=('y', 'max'), burst=('pattern', lambda x: (x == 'burst').any()), slow=('pattern', lambda x: (x == 'slow_drip').any())).reset_index()
    else:
        d = d.assign(burst=d.pattern == 'burst', slow=d.pattern == 'slow_drip')
    y = d.y.values; s = d.s.values
    res = dict(level=level, method=name, n=len(d), pos=int(y.sum()), roc=roc(y, s), pr=float(average_precision_score(y, s)))
    thr = np.quantile(s[y == 0], 0.99)
    res['rec@1%FPR'] = float((s[y == 1] > thr).mean())
    for k in ('burst', 'slow'):
        m = (y == 0) | d[k].values
        res['roc_' + k] = roc(y[m], s[m]) if d[k].any() else np.nan
        if d[k].any():
            t = np.quantile(s[m][y[m] == 0], 0.99); res['rec_' + k] = float((s[m][y[m] == 1] > t).mean())
    return res


def roc(y, s):
    return float(roc_auc_score(y, s)) if len(set(y)) > 1 else np.nan


rows = []
scores = {}
for fs_name, cols in (('behaviour_only', BEH), ('with_pdp', PDP)):
    for kind in ('IForest', 'LOF'):
        sc = np.zeros(len(df))
        for c in chunks:
            te = df[df.chunk == c]; tr = df[(df.chunk != c) & (df.y == 0)]
            sc[te.index] = fit_score(cols, kind, tr, te)
        scores[(fs_name, kind)] = sc
        for level in ('request', 'window'):
            rows.append(evaluate(f'{fs_name} {kind}', df, sc, level))
# baselines
for level in ('request', 'window'):
    rows.append(evaluate('RULE pdp_foreign', df, (df.verdict == 'foreign').astype(float).values, level))
    for f in ('uniq_obj_5m', 'uniq_obj_30m', 'newpair_30m'):
        rows.append(evaluate('single ' + f, df, df[f].values.astype(float), level))
res = pd.DataFrame(rows)
res.to_csv(OUT / 'results_loco.csv', index=False)
pd.set_option('display.width', 260)
print(res.sort_values(['level', 'method']).round(3).to_string(index=False))
print('\nverdict among attack requests:', dict(collections.Counter(df[df.y == 1].verdict)), '| among benign:', dict(collections.Counter(df[df.y == 0].verdict)))
