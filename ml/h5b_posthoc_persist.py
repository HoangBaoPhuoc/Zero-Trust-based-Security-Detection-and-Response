#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (14/12/2026): time-ordered split (train H5[+H5b train] -> H5b test) with persistence k."""
from pathlib import Path
exec((Path(__file__).resolve().parent/'h5b_posthoc_diag.py').read_text().split("globals().update(g)")[0])
globals().update(g)
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
both = pd.concat([fit_old, train_new]).reset_index(drop=True)
o = te.sort_values(['user', 'win']).index.values
s_ = te.loc[o]
follows = ((s_.user == s_.user.shift()) & (s_.win - s_.win.shift() == 1)).values
def persist(f, k):
    a = f[o]; run = a.copy(); chain = np.ones(len(a), bool)
    for i in range(1, k):
        chain &= np.r_[np.zeros(i - 1, bool), follows[:len(a) - i + 1]]
        run &= np.r_[np.zeros(i, bool), a[:-i]] & chain
    out = np.zeros(len(f), bool); out[o] = run
    return out
rows = []
for name, fit in (('train H5 (primary)', fit_old), ('train H5+H5b (secondary)', both)):
    X, y = fit[cols].values.astype(float), fit.y.values
    for seed in range(10):
        mk = lambda: RandomForestClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=seed)
        oof = np.zeros(len(fit))
        for i, j in GroupKFold(5).split(X, y, (fit.t0 // 7200).astype(int)):
            oof[j] = mk().fit(X[i], y[i]).predict_proba(X[j])[:, 1]
        sc_ = mk().fit(X, y).predict_proba(te[cols].values.astype(float))[:, 1]
        for q in (.999, .9995, .9999):
            raw = sc_ > np.quantile(oof[y == 0], q)
            for k in (1, 2, 3):
                r = u.metrics((rule(te) | (gate(te) & persist(raw, k))).astype(float), te, .5)
                rows.append(dict(train=name, q=q, k=k, caught=round(r['unit_recall'] * r['units']), alerts=r['false_alerts_per_day']))
t = pd.DataFrame(rows)
print(t.groupby(['train', 'q', 'k']).agg(caught_min=('caught', 'min'), caught_max=('caught', 'max'),
      alerts_med=('alerts', 'median'), alerts_max=('alerts', 'max')).round(2).to_string())
