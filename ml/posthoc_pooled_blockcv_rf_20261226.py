# RANDOM FOREST variant, 26/12/2026, supplementary and post-hoc (XGB result already known). Only the model line and output names differ from posthoc_pooled_blockcv_xgb_20261223.py.
# XGBOOST ONLY variant (23/12 ~08:40 UTC): thesis primary model is XGBoost (declared 09/12); otherwise identical to posthoc_pooled_blockcv_20261223.py.
# 7 campaigns (env1, env2, v1120, H5, H5b, H6, whole H7), 2-hour blocks (an attack unit never spans two blocks).
# Outer: 5-fold by block (StratifiedGroupKFold on campaign x has-attack). Purge: train drops blocks adjacent (+-1, same
# campaign) to any test block. Inner (outer-train only): 4-fold by block OOF chooses model {XGB, HistGB},
# threshold quantile and k in {1, 2}: most units caught with false alerts/day <= BUDGET, then fewest alerts.
# 16 features = train/h7.py set minus A_pct_5xx (always 0). Nothing is chosen on the outer test fold.
# Run from repo root: ~/ml-venv/bin/python ml/posthoc_pooled_blockcv_20261223.py <fold 0-4> <budget> <out dir>
import sys, io, contextlib, json; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']
import numpy as np, pandas as pd
from pathlib import Path
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
from sklearn.ensemble import RandomForestClassifier
import h7, h6, train as T
fold, budget, out = int(sys.argv[1]), float(sys.argv[2]), Path(sys.argv[3])
H7DIR = h7.R/'results/campaign-h7-20261222T0133Z'
with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
h6wd, _ = h6.camp_windows(h7.H6DIR.resolve(), 'H6', h6.plan_start(h7.H6DIR), h7.R/'train/clean/build')
h7wd, _ = h6.camp_windows(H7DIR.resolve(), 'H7', h6.plan_start(H7DIR), h7.R/'results/pooled-20261223/h7build')
F = [c for c in feats if c not in h7.DROP and c != 'A_pct_5xx'] + ['new_obj_popularity']
cols = [c for c in old.columns if c in h6wd.columns and c in h7wd.columns and c != 'split']
D = pd.concat([old[cols], h6wd[cols], h7wd[cols]]).reset_index(drop=True)
bl = D.groupby('block').agg(camp=('camp', 'first'), att=('y', 'max')); bl['idx'] = bl.index.str.rsplit('_', n=1).str[1].astype(int)
strat = (bl.camp + '_' + bl.att.astype(str)).values
folds = list(StratifiedGroupKFold(5, shuffle=True, random_state=0).split(bl, strat, bl.index))
test_bl = set(bl.index[folds[fold][1]])
near = {f'{c}_{i + d}' for c, i in zip(bl.loc[list(test_bl)].camp, bl.loc[list(test_bl)].idx) for d in (-1, 1)}
tr = D[~D.block.isin(test_bl | near)].reset_index(drop=True); te = h6.Part(D[D.block.isin(test_bl)])
MODELS = {'RF': lambda y: RandomForestClassifier(200, min_samples_leaf=5, n_jobs=4, random_state=0)}   # same settings as table 7.5 of the report, not tuned
def fit(name, d): return MODELS[name](d.y.values).fit(d[F].values.astype(float), d.y.values)
sc = lambda m, d: m.predict_proba(d[F].values.astype(float))[:, 1]
p = h6.Part(tr); best = None
for name in MODELS:
    oof = np.zeros(len(tr))
    for a, b in GroupKFold(4).split(tr, tr.y, tr.block): oof[b] = sc(fit(name, tr.iloc[a]), tr.iloc[b])
    for q in (.99, .995, .998, .999, .9995, .9998, .9999, .99995):
        thr = float(np.quantile(oof[p.d.y.values == 0], q))
        for k in (1, 2):
            r = p.judge(p.apply(oof > thr, k, 'ML alone')); key = (r['alerts_day'] <= budget, r['caught'], -r['alerts_day'])
            if best is None or key > best[0]: best = (key, name, thr, k, r)
_, name, thr, k, ri = best
s = sc(fit(name, tr), te.d); f = te.apply(s > thr, k, 'ML alone')
te.d.assign(score=s, flag=f)[['camp', 'user', 't0', 'block', 'unit', 'cls', 'y', 'score', 'flag']].to_csv(out/f'rf-fold{fold}-b{budget:g}.csv.gz', index=False)
r = te.judge(f)
res = dict(fold=fold, budget=budget, model=name, k=k, inner=f"{ri['caught']}/{ri['units']} @{ri['alerts_day']:.2f}",
           days=round(te.days, 2), caught=r['caught'], units=r['units'], fa=round(r['alerts_day'], 2), prec=round(r['precision'], 3))
json.dump(res, open(out/f'rf-fold{fold}-b{budget:g}.json', 'w')); print(res)
