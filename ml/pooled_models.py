#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (14/12/2026): pool env2 + H5 + H5b, compare many models under grouped shuffled 5-fold CV.
Folds are 2 h blocks per campaign (attack unit kept whole). Threshold = 99.9th pct of inner out-of-fold benign scores.
env1 is left out (incomplete logs). All test windows of all campaigns were already seen: not a confirmatory result."""
import sys, json
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import h5_v1 as h, uop_v8 as u
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import SVC, OneClassSVM
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler, FunctionTransformer
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
from xgboost import XGBClassifier

OUT = u.REPO / 'results/pooled-models'; OUT.mkdir(parents=True, exist_ok=True)
env2 = (u.REPO / 'results/campaign-v8-env2-20261129T1521Z', u.boundaries)
u.CAMPAIGN = env2[0]
b2 = env2[1]()
orig_windows, orig_bounds = u.uop_windows, u.boundaries
parts = []
for camp, path, bounds in (('env2', env2[0], b2), ('H5', u.REPO/'results/campaign-h5-20261211T0642Z', None),
                           ('H5b', u.REPO/'results/campaign-h5b-20261213T0827Z', 'h5b')):
    u.uop_windows, u.boundaries = orig_windows, orig_bounds
    if bounds == 'h5b':
        s = json.loads((path/'attacks-supp/plan.json').read_text())['start']
        bounds = dict(T_EVAL=s, T_VAL=s + 21600, T_TEST=s + 21600)
    h.setup(path, OUT/camp, bounds)
    wd = u.build(final=True)[0]
    wd = wd[wd.part.isin(['train', 'val', 'test'])].assign(camp=camp)
    print(camp, len(wd), 'windows,', int(wd.y.sum()), 'attack,', wd[wd.y == 1].unit.nunique(), 'units', flush=True)
    parts.append(wd)
d = pd.concat(parts).reset_index(drop=True)
cols = h.SETS['base']
start = d.t0.where(d.y == 0, d.groupby(['camp', d.unit.astype(str)]).t0.transform('min'))
grp = pd.factorize(d.camp + '_' + (start // 7200).astype(int).astype(str))[0]
X, y = d[cols].values.astype(float), d.y.values
rule = ((d.new_user_object_pair_count > 0) & (d.new_obj_popularity >= 1)).values
gate = (d.new_user_object_pair_count > 0).values & ~rule

log = FunctionTransformer(lambda Z: np.sign(Z) * np.log1p(np.abs(Z)))
sc = lambda m: make_pipeline(log, StandardScaler(), m)
MODELS = {   # name: (factory(y, seed), novelty, max benign rows for training)
    'RandomForest': (lambda y, s: RandomForestClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=-1, random_state=s), False, None),
    'ExtraTrees': (lambda y, s: ExtraTreesClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=-1, random_state=s), False, None),
    'XGBoost': (lambda y, s: XGBClassifier(n_estimators=300, max_depth=2, learning_rate=.05, subsample=.8, colsample_bytree=.8,
                scale_pos_weight=max(1.0, (y == 0).sum() / max(1, y.sum())), n_jobs=-1, random_state=s), False, None),
    'HistGB': (lambda y, s: HistGradientBoostingClassifier(max_depth=3, learning_rate=.05, class_weight='balanced', random_state=s), False, None),
    'LogReg': (lambda y, s: sc(LogisticRegression(max_iter=5000, class_weight='balanced')), False, None),
    'MLP': (lambda y, s: sc(MLPClassifier((32, 16), alpha=1e-2, max_iter=300, random_state=s)), False, None),
    'SVM-RBF': (lambda y, s: sc(SVC(class_weight='balanced')), False, 15000),
    'IForest': (lambda y, s: IsolationForest(n_estimators=300, random_state=s, n_jobs=-1), True, None),
    'LOF': (lambda y, s: sc(LocalOutlierFactor(n_neighbors=35, novelty=True)), True, 20000),
    'OCSVM': (lambda y, s: sc(OneClassSVM(nu=.05)), True, 15000),
}
def fit_score(name, idx, seed):
    make, nov, cap = MODELS[name]
    rng = np.random.default_rng(seed)
    b, a = idx[y[idx] == 0], idx[y[idx] == 1]
    if cap and len(b) > cap:
        b = rng.choice(b, cap, replace=False)
    tr = b if nov else np.concatenate([b, a])
    m = make(y[tr], seed).fit(X[tr], y[tr])
    if nov:
        return lambda j: -m.score_samples(X[j])
    return (lambda j: m.predict_proba(X[j])[:, 1]) if hasattr(m, 'predict_proba') else (lambda j: m.decision_function(X[j]))

def cv(name, seed):
    flag = np.zeros(len(d), bool)
    for i, j in StratifiedGroupKFold(5, shuffle=True, random_state=seed).split(X, y, grp):
        oof = np.zeros(len(i))
        for a, b in GroupKFold(3).split(i, y[i], grp[i]):
            oof[b] = fit_score(name, i[a], seed)(i[b])
        flag[j] = fit_score(name, i, seed)(j) > np.quantile(oof[y[i] == 0], .999)
    return flag

rows = []
def add(det, mode, f):
    for camp in ('env2', 'H5', 'H5b'):
        m = (d.camp == camp).values
        r = u.metrics(f[m].astype(float), d[m].reset_index(drop=True), .5)
        rows.append(dict(model=det, mode=mode, camp=camp, caught=round(r['unit_recall'] * r['units']), units=r['units'],
                         alerts_day=r['false_alerts_per_day'], window_recall=r['recall']))
    pd.DataFrame(rows).to_csv(OUT/'results.csv', index=False)
add('rule', 'rule', rule)
for name in MODELS:
    f = cv(name, 0)
    add(name, 'ML alone', f); add(name, 'rule+ML', rule | (gate & f))
    print('done', name, flush=True)
t = pd.DataFrame(rows)
print(t.pivot_table(index=['mode', 'model'], columns='camp', values=['caught', 'alerts_day']).round(1).to_string())
print(t.groupby('camp').units.first())
