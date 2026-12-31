#!/usr/bin/env python3
"""Adaptation to new benign behaviour, fixed 15/12/2026 before running (exploratory, data examined before).
Base = the H5 step of rolling.py (trained on v1120, env1, env2). Adaptation data = first N hours of H5. Test = H5 after 24 h.
feedback: add the BENIGN windows the base system falsely alerted on in those N hours, retrain with the same settings,
          threshold at the same validation quantile.   recalibrate: keep the model, raise the threshold to that quantile of the
          unlabelled traffic of those N hours (attacks in it included)."""
import sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import train as T

d, feats = T.load()
past = d.camp.isin(['v1120', 'env1', 'env2'])
first = d.t0.where(d.y == 0, d.groupby(d.unit.fillna('-')).t0.transform('min'))
cut = first[past & (d.y == 1)].groupby(d.unit).min().quantile(0.8)
tr, va = d[past & (first < cut)], T.Part(d[past & (first >= cut)])
h5 = d.camp == 'H5'
start = d.t0[h5].min()
te = T.Part(d[h5 & (first >= start + 86400)])
X = lambda x: x[feats].values.astype(float)

def run(part, sc, thr, k):
    return part.apply(sc > thr, k, 'rule+ML')

rows = []
for name, flag in (('rule history', te.rule), ('rule any-new', te.rule | te.new)):
    rows.append(dict(model=name, method='rule', hours=0, added=0, **te.judge(flag)))
for name in ('XGBoost', 'HistGB', 'RandomForest'):
    a = joblib.load(T.HERE/f'rolling/H5/models/{name}-rule_ML.joblib')
    base, thr, k = a['model'], a['threshold'], a['k']
    q = float((T.scores(base, X(va.d))[va.d.y.values == 0] <= thr).mean())
    make = T.MODELS[name][0]
    for hours in (0, 2, 4, 8, 12, 24):
        ad = T.Part(d[h5 & (d.t0 < start + hours * 3600)]) if hours else None
        rows.append(dict(model=name, method='recalibrate', hours=hours, added=0,
                         **te.judge(run(te, T.scores(base, X(te.d)), max(thr, np.quantile(T.scores(base, X(ad.d)), q)) if hours else thr, k))))
        extra = ad.d[(run(ad, T.scores(base, X(ad.d)), thr, k) & ad.new & ~ad.rule) & (ad.d.y.values == 0)] if hours else tr.iloc[:0]
        new = pd.concat([tr, extra])
        m = make(dict(a['params']), (new.y == 0).sum() / max(1, new.y.sum())).fit(X(new), new.y.values)
        t2 = float(np.quantile(T.scores(m, X(va.d))[va.d.y.values == 0], min(q, 1)))
        rows.append(dict(model=name, method='feedback', hours=hours, added=len(extra), **te.judge(run(te, T.scores(m, X(te.d)), t2, k))))
        print(name, hours, 'done', flush=True)
out = pd.DataFrame(rows); out.to_csv(T.HERE/'results/adapt.csv', index=False)
print(out[['model', 'method', 'hours', 'added', 'caught', 'units', 'ml_recovered', 'rule_missed', 'alerts_day']].round(2).to_string(index=False))
