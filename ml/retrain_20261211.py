#!/usr/bin/env python3
"""POST-HOC (11/12/2026, after the test set had been seen): retrain supervised ML without PDP features.
Fix: thresholds come from OUT-OF-FOLD scores of training benign windows (2 h time blocks), not in-sample scores.
The candidate is SELECTED on train->val only (unit recall, then false alerts/day at the 99.9th pct, then PR-AUC);
only then is test scored. Never writes into final/."""
import json, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.preprocessing import QuantileTransformer
from sklearn.pipeline import make_pipeline
from xgboost import XGBClassifier
import uop_v8 as u

OUT = u.OUT / 'posthoc-20261211'; OUT.mkdir(exist_ok=True)
wd, _, _ = u.build(True)
tr, va, te = (wd[wd.part == p].reset_index(drop=True) for p in ('train', 'val', 'test'))
full = u.SETS['A+UOP_noPDP']
OBJ = [c for c in full if c in ('A_n_obj', 'A_n_obj_new', 'A_frac_obj_new', 'uniq_obj_30m', 'uniq_vs_own_base',
                                'max_popularity', 'obj_req_ratio')]
SETS = {'full19': full, 'object7': OBJ, 'no_volume': OBJ + ['A_path_entropy', 'A_rw_ratio', 'A_gap_cv', 'A_pct_4xx']}


def models(y):
    w = max(1.0, (y == 0).sum() / max(1, y.sum()))
    for d in (2, 3, 5):
        yield f'xgb_d{d}', lambda d=d: XGBClassifier(n_estimators=300, max_depth=d, learning_rate=0.05, subsample=0.8,
                                                     colsample_bytree=0.8, scale_pos_weight=w, n_jobs=4, random_state=0)
    for name, cls in (('rf', RandomForestClassifier), ('extratrees', ExtraTreesClassifier)):
        yield name, lambda c=cls: c(n_estimators=300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=0)
    yield 'logreg', lambda: make_pipeline(QuantileTransformer(n_quantiles=200, random_state=0),
                                          LogisticRegression(class_weight='balanced', max_iter=2000))


def fit_oof(make, d, cols):
    X, y = d[cols].values, d.y.values
    oof = np.zeros(len(d))
    for i, j in GroupKFold(5).split(X, y, (d.t0 // 7200).astype(int)):
        oof[j] = make().fit(X[i], y[i]).predict_proba(X[j])[:, 1]
    m = make().fit(X, y)
    return (lambda t: m.predict_proba(t[cols].values)[:, 1]), oof


def ev(s, oof, d, fit):
    r = {}
    for n, q in (('99', .99), ('999', .999)):
        thr = np.quantile(oof[fit.y.values == 0], q)
        x = u.metrics(s, d, thr)
        r.update({f'{k}_{n}': x[k] for k in ('unit_recall', 'false_alerts_per_day', 'recall', 'FPR')})
        r['thr_' + n] = float(thr)
    r['PR_AUC'] = x['PR_AUC']
    return r


val = []
for sn, cols in SETS.items():
    for mn, make in models(tr.y.values):
        f, oof = fit_oof(make, tr, cols)
        val.append(dict(set=sn, model=mn, **ev(f(va), oof, va, tr)))
val = pd.DataFrame(val).sort_values(['unit_recall_999', 'false_alerts_per_day_999', 'PR_AUC'], ascending=[False, True, False])
val.to_csv(OUT / 'retrain_val.csv', index=False)
show = ['set', 'model', 'unit_recall_999', 'false_alerts_per_day_999', 'recall_999', 'unit_recall_99', 'false_alerts_per_day_99', 'PR_AUC']
print('=== VAL (selection)\n' + val[show].round(3).to_string(index=False))
best = val.iloc[0]

fit = pd.concat([tr, va]).reset_index(drop=True)
rows = []
for sn, cols in SETS.items():                       # all candidates saved for transparency; headline = the val pick
    for mn, make in models(fit.y.values):
        f, oof = fit_oof(make, fit, cols)
        s = f(te)
        new = te.A_n_obj_new.values > 0
        r = dict(set=sn, model=mn, selected=(sn == best['set'] and mn == best['model']), **ev(s, oof, te, fit))
        for n in ('99', '999'):
            for tag, m in (('new', new), ('nonew', ~new)):
                r[f'recall_{tag}_{n}'] = float((s[(te.y == 1).values & m] > r['thr_' + n]).mean())
        rows.append(r)
res = pd.DataFrame(rows)
res.to_csv(OUT / 'retrain_test.csv', index=False)
cols = ['set', 'model', 'selected', 'unit_recall_99', 'false_alerts_per_day_99', 'recall_99', 'unit_recall_999',
        'false_alerts_per_day_999', 'recall_999', 'recall_nonew_999', 'PR_AUC']
print('=== TEST\n' + res[cols].round(3).to_string(index=False))
