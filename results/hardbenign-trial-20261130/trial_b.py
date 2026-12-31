#!/usr/bin/env python3
"""TRIAL B (exploratory): same as trial.py, but the benign training set ALSO contains env2 c0013 windows (incl. hard-benign).
Test: env2 c0014 (FPR per class, 2 attack windows) + dev c0005-07 attacks (recall; different environment). Threshold = 99th pct train benign."""
import sys; sys.argv = sys.argv[:1]
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import QuantileTransformer
import trial as T
dev, e2 = T.dev_windows(), T.env2_windows()
tr = pd.concat([dev[dev.chunk.isin(T.up.TRAIN) & (dev.y == 0)], e2[(e2.chunk == T.ENV2_CHUNKS[0]) & (e2.y == 0)]])
te = e2[e2.chunk == T.ENV2_CHUNKS[1]].reset_index(drop=True)
da = dev[~dev.chunk.isin(T.up.TRAIN) & (dev.y == 1)]
rows = []; rng = np.random.RandomState(0)
def add(name, f, s_tr):
    thr = np.quantile(s_tr, .99); r = dict(method=name, dev_attack_recall=float((f(da) > thr).mean()))
    fl = f(te) > thr
    for c in sorted(te.cls.unique()): r[c] = float(fl[(te.cls == c).values].mean())
    r['FPR_all_benign_c0014'] = float(fl[te.y.values == 0].mean()); rows.append(r)
add('RULE pdp_foreign', lambda d: d.pdp_foreign_any.values, tr.pdp_foreign_any.values)
for sn, cols in T.SETS.items():
    qt = QuantileTransformer(n_quantiles=200).fit(tr[cols]); a = qt.transform(tr[cols])
    sub = rng.choice(len(a), min(len(a), 20000), replace=False)
    for mn, m in {'IForest': IsolationForest(n_estimators=300, random_state=0).fit(a),
                  'LOF': LocalOutlierFactor(n_neighbors=35, novelty=True).fit(a[sub]),
                  'OCSVM': OneClassSVM(nu=0.01, gamma='scale').fit(a[sub])}.items():
        add(f'{sn} {mn}', (lambda m, qt, cols: lambda d: -m.score_samples(qt.transform(d[cols])))(m, qt, cols), -m.score_samples(a))
r = pd.DataFrame(rows); r.to_csv('results_b.csv', index=False)
pd.set_option('display.width', 250); pd.set_option('display.max_columns', 30)
print(f'train benign {len(tr)} (env2 c0013 {int((tr.chunk == T.ENV2_CHUNKS[0]).sum())}) | dev attacks {len(da)}')
print(r.rename(columns=lambda c: c.replace('HB:', '').replace('_multi_own_reports', '').replace('_create_then_read', '')
               .replace('_slow_drip_own', '').replace('_burst_own_mixed', '')).round(3).to_string(index=False))
