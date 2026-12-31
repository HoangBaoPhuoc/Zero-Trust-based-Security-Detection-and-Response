#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (13/12/2026): written AFTER the H5 test set was scored by h5_v1.py. Not a confirmatory result.
Tries hybrid rule+ML, more model families and one new feature. Selection uses train+val out-of-fold scores only."""
import bisect, json, sys
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import h5_v1 as h, uop_v8 as u
from sklearn.ensemble import (RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier,
                              IsolationForest)
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import SVC, OneClassSVM
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler, FunctionTransformer
from sklearn.model_selection import GroupKFold
from xgboost import XGBClassifier

OUT = u.REPO / 'results/h5-explore'
h.setup('results/campaign-h5-20261211T0642Z', OUT)

# create_credit: successful report creations by the user minus first reads of reports nobody else had touched (causal)
keep = {}
ann, af = u.annotate, u.a_features
u.annotate = lambda df: keep.setdefault('obj', ann(df))
def a_features(http, wd):
    keep['http'] = http
    return af(http, wd)
u.a_features = a_features
wd, meta, ut = u.build(final=True)
obj, http = keep['obj'], keep['http']
posts = http[(http.method == 'POST') & http.path.str.contains('contact_mechanic') & http.code.astype(str).str.startswith('2')]
print('report creations', len(posts))
pt = {n: np.sort(g.ts.values) for n, g in posts.groupby('user')}
o = obj[(obj.kind == 'report') & obj.pair_new & (obj.popularity == 0)]
rt = {n: np.sort(g.ts.values) for n, g in o.groupby('user')}
def credit(r):
    end = r.win * u.STEP
    return bisect.bisect_left(pt.get(r.user, []), end) - bisect.bisect_left(rt.get(r.user, []), end)
wd['create_credit'] = [credit(r) for r in wd.itertuples()]

fit = wd[wd.part.isin(['train', 'val'])].reset_index(drop=True)
te = wd[wd.part == 'test'].reset_index(drop=True)
rule = lambda d: ((d.new_user_object_pair_count > 0) & (d.new_obj_popularity >= 1)).values
unseen = lambda d: (d.new_user_object_pair_count > 0).values & ~rule(d)     # the only windows the ML part may add
SETS = {'base': h.SETS['base'], 'base+pop': h.SETS['base+pop'], 'base+pop+credit': h.SETS['base+pop'] + ['create_credit']}
w = (fit.y == 0).sum() / fit.y.sum()
log = FunctionTransformer(lambda X: np.sign(X) * np.log1p(np.abs(X)))
sc = lambda m: make_pipeline(log, StandardScaler(), m)
SUP = {
    'XGBoost d2': lambda: XGBClassifier(n_estimators=300, max_depth=2, learning_rate=.05, subsample=.8, colsample_bytree=.8, scale_pos_weight=w, n_jobs=4, random_state=0),
    'XGBoost d3': lambda: XGBClassifier(n_estimators=300, max_depth=3, learning_rate=.05, subsample=.8, colsample_bytree=.8, scale_pos_weight=w, n_jobs=4, random_state=0),
    'RandomForest': lambda: RandomForestClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=0),
    'ExtraTrees': lambda: ExtraTreesClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=0),
    'HistGB': lambda: HistGradientBoostingClassifier(max_depth=3, learning_rate=.05, class_weight='balanced', random_state=0),
    'LogReg': lambda: sc(LogisticRegression(max_iter=5000, class_weight='balanced')),
    'MLP': lambda: sc(MLPClassifier((32, 16), alpha=1e-2, max_iter=500, random_state=0)),
    'SVM-RBF': lambda: sc(SVC(class_weight='balanced')),
}
NOV = {
    'IForest': lambda: IsolationForest(n_estimators=300, random_state=0),
    'LOF': lambda: sc(LocalOutlierFactor(n_neighbors=35, novelty=True)),
    'OCSVM': lambda: sc(OneClassSVM(nu=.05)),
}

def scorer(m, X, y, novelty):
    if novelty:
        m.fit(X[y == 0]); return lambda Z: -m.score_samples(Z)
    m.fit(X, y)
    return (lambda Z: m.predict_proba(Z)[:, 1]) if hasattr(m, 'predict_proba') else m.decision_function

def scores(make, cols, novelty):
    X, y = fit[cols].values.astype(float), fit.y.values
    oof = np.zeros(len(fit))
    for i, j in GroupKFold(5).split(X, y, (fit.t0 // 7200).astype(int)):
        oof[j] = scorer(make(), X[i], y[i], novelty)(X[j])
    return oof, scorer(make(), X, y, novelty)(te[cols].values.astype(float))

def row(name, sn, mode, pct, d, flag):
    r = u.metrics(flag.astype(float), d, .5)
    out = dict(model=name, set=sn, mode=mode, pct=pct, unit_recall=r['unit_recall'], units=r['units'],
               alerts_day=r['false_alerts_per_day'], recall=r['recall'])
    if d is te:
        for v in ('interleave', 'scan', 'slow'):
            a = d[d.cls == 'attack:' + v]
            out['units_' + v] = int(pd.Series(flag[a.index]).groupby(a.unit.values).any().sum())
    return out

val_rows, test_rows = [], []
def add(name, sn, mode, pct, ff, ft):
    val_rows.append(row(name, sn, mode, pct, fit, ff)); test_rows.append(row(name, sn, mode, pct, te, ft))

add('rule only', '-', 'rule', '-', rule(fit), rule(te))
cr = lambda d: unseen(d) & (d.create_credit < 0).values
add('rule + credit<0 (no ML)', '-', 'rule', '-', rule(fit) | cr(fit), rule(te) | cr(te))
for sn, cols in SETS.items():
    for group, novelty in ((SUP, False), (NOV, True)):
        for name, make in group.items():
            oof, st = scores(make, cols, novelty)
            for pct, q in h.Q.items():
                thr = np.quantile(oof[fit.y == 0], q)
                add(name, sn, 'ML alone', pct, oof > thr, st > thr)
                add(name, sn, 'rule+ML', pct, rule(fit) | (unseen(fit) & (oof > thr)), rule(te) | (unseen(te) & (st > thr)))
    print(sn, 'done')

V, T = pd.DataFrame(val_rows), pd.DataFrame(test_rows)
V.to_csv(OUT / 'oof_trainval.csv', index=False); T.to_csv(OUT / 'test_posthoc.csv', index=False)
key = ['model', 'set', 'mode', 'pct']
sel = V[V.model != 'rule only'][~V.model.str.startswith('rule')]
sel = sel.sort_values(['unit_recall', 'alerts_day', 'recall'], ascending=[False, True, False], kind='stable')
pick = sel.groupby(['mode', 'pct'], sort=False).head(1)[key]
pd.set_option('display.width', 250)
print('\n== create_credit among windows with an unseen new object (train+val / test)')
for d in (fit, te):
    print(d[unseen(d)].groupby('y').create_credit.describe().round(2).to_string())
print('\n== selected on train+val, then read on test\n', pick.merge(T, on=key).round(3).to_string(index=False))
print('\n== fixed rules\n', T[T['mode'] == 'rule'].round(3).to_string(index=False))
h9 = T[(T['mode'] != 'rule') & (T.pct == '999')].sort_values(['unit_recall', 'alerts_day'], ascending=[False, True])
print('\n== all 99.9 configs ranked on TEST (not a selection)\n', h9.head(15).round(3).to_string(index=False))
print('\nconfigs tried', len(V) - 2, '| 20/20 with <18.3 alerts/day:', int(((T.unit_recall == 1) & (T.alerts_day < 18.29) & (T['mode'] != 'rule')).sum()))
