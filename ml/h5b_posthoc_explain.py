#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (14/12/2026): for the secondary hybrid (RF refit with H5b train): (1) exact feature-row
duplicates between train and test, and the result after removing them from train; (2) feature-group ablation."""
from pathlib import Path
exec((Path(__file__).resolve().parent/'h5b_posthoc_diag.py').read_text().split("globals().update(g)")[0])
globals().update(g)
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
pd.set_option('display.width', 250)
both = pd.concat([fit_old, train_new]).reset_index(drop=True)
key = lambda d: pd.util.hash_pandas_object(d[cols].astype(float).round(6), index=False)
ktr, kte = key(both), key(te)
dup = kte.isin(set(ktr))
print('== duplicates: test windows whose 19 features equal a train window')
for name, m in (('benign', te.y == 0), ('attack', te.y == 1), ('gated attack', (te.y == 1) & gate(te))):
    print(f'{name}: {int(dup[m].sum())}/{int(m.sum())}')
def run(fit, c, seeds=range(10)):
    out = []
    for s in seeds:
        X, y = fit[c].values.astype(float), fit.y.values
        mk = lambda: RandomForestClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=s)
        oof = np.zeros(len(fit))
        for i, j in GroupKFold(5).split(X, y, (fit.t0 // 7200).astype(int)):
            oof[j] = mk().fit(X[i], y[i]).predict_proba(X[j])[:, 1]
        f = rule(te) | (gate(te) & (mk().fit(X, y).predict_proba(te[c].values.astype(float))[:, 1] > np.quantile(oof[y == 0], .999)))
        r = u.metrics(f.astype(float), te, .5)
        out.append((round(r['unit_recall'] * r['units']), r['false_alerts_per_day']))
    a = np.array(out)
    return dict(caught_min=int(a[:, 0].min()), caught_med=float(np.median(a[:, 0])), caught_max=int(a[:, 0].max()),
                alerts_med=round(float(np.median(a[:, 1])), 2), alerts_max=round(float(a[:, 1].max()), 2))
print('\n== train rows identical to a test row removed', int(ktr.isin(set(kte)).sum()))
print(run(both[~ktr.isin(set(kte)).values].reset_index(drop=True), cols))
obj = ['unique_object_count', 'resp_bytes_sum', 'new_user_object_pair_count', 'uniq_obj_30m', 'uniq_vs_own_base',
       'max_popularity', 'obj_req_ratio', 'A_n_obj', 'A_n_obj_new', 'A_frac_obj_new']
groups = {'all 21': [], 'no timing (gap, rt)': ['A_gap_mean', 'A_gap_cv', 'A_rt_p95'],
          'no volume (req, path, bytes)': ['A_n_req', 'A_n_path', 'A_path_entropy', 'A_rw_ratio', 'A_bytes_sum', 'A_bytes_max'],
          'no object features': obj, 'object features only': [c for c in cols if c not in obj]}
groups.update({'without ' + c: [c] for c in cols})
rows = []
for name, drop in groups.items():
    seeds = range(10) if not name.startswith('without ') else range(5)
    rows.append(dict(variant=name, n=len(cols) - len(drop), **run(both, [c for c in cols if c not in drop], seeds)))
t = pd.DataFrame(rows); t.to_csv(S/'ablation.csv', index=False)
print('\n== ablation\n', t.to_string(index=False))
