#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (14/12/2026): pool H5 + H5b, grouped nested CV (2 h blocks, attack unit kept whole)."""
import sys
from pathlib import Path
exec((Path(__file__).resolve().parent/'h5b_posthoc_diag.py').read_text().split("globals().update(g)")[0])
globals().update(g)
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
pd.set_option('display.width', 250)
all_ = pd.concat([old[old.part.isin(['train','val','test'])].assign(camp='H5'),
                  new[new.part.isin(['train','test'])].assign(camp='H5b')]).reset_index(drop=True)
start = all_.t0.where(all_.y == 0, all_.groupby(['camp', all_.unit.astype(str)]).t0.transform('min'))
grp = pd.factorize(all_.camp + '_' + (start // 7200).astype(int).astype(str))[0]
X, y = all_[cols].values.astype(float), all_.y.values
R, G = rule(all_), gate(all_)
def run(make, seed, keep_mask):
    flag = np.zeros(len(all_), bool)
    for i, j in StratifiedGroupKFold(5, shuffle=True, random_state=seed).split(X, y, grp):
        i = i[keep_mask[i]]
        oof = np.zeros(len(i))
        for a_, b_ in GroupKFold(4).split(i, y[i], grp[i]):
            oof[b_] = make(y[i][a_], seed).fit(X[i][a_], y[i][a_]).predict_proba(X[i][b_])[:, 1]
        m = make(y[i], seed).fit(X[i], y[i])
        flag[j] = m.predict_proba(X[j])[:, 1] > np.quantile(oof[y[i] == 0], .999)
    return flag
rf = lambda yy, s: RandomForestClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=s)
xg = lambda yy, s: XGBClassifier(n_estimators=300, max_depth=2, learning_rate=.05, subsample=.8, colsample_bytree=.8,
    scale_pos_weight=max(1.0, (yy==0).sum()/max(1, yy.sum())), n_jobs=4, random_state=s)
rows = []
def score(name, seed, f):
    for camp in ('H5', 'H5b'):
        m = (all_.camp == camp).values; d = all_[m].reset_index(drop=True)
        r = u.metrics(f[m].astype(float), d, .5)
        rows.append(dict(detector=name, camp=camp, seed=seed, caught=round(r['unit_recall']*r['units']), units=r['units'], alerts_day=r['false_alerts_per_day']))
score('rule', 0, R)
full = np.ones(len(all_), bool)
for s in range(5):
    for name, mk in (('RF', rf), ('XGB', xg)):
        f = run(mk, s, full); score(name+' alone', s, f); score('rule+'+name, s, R | (G & f))
    print('seed', s, flush=True)
t = pd.DataFrame(rows).groupby(['camp','detector'])[['caught','units','alerts_day']].agg(['min','median','max'])
print(t.round(2).to_string())
