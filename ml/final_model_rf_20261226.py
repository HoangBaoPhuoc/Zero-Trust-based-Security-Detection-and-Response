# RANDOM FOREST comparison model, 26/12/2026: same procedure as final_model_xgb_20261223.py. NOT the thesis model; only for the side-by-side with XGBoost on B1.
# XGBOOST ONLY (23/12 ~08:40 UTC): thesis primary model is XGBoost (declared 09/12). Supersedes train/final-20261223 (HistGB), kept as record.
# FINAL MODEL 23/12/2026: the tier-1 procedure (ml/posthoc_pooled_blockcv_xgb_20261223.py) run ONCE on all 7 campaigns.
# ML alone, no rules, 16 features, budget <= 2 false alerts/day (fixed), inner 4-fold by 2 h block chooses
# model {XGB, HistGB}, threshold quantile and k in {1, 2}. Expected performance = the 5-fold blocked CV result
# (365/384, 2.25/day); never score this model on these 7 campaigns. Frozen with sha256 before any new data is looked at.
# Run from repo root: ~/ml-venv/bin/python ml/final_model_xgb_20261223.py
import sys, io, contextlib, json, hashlib, time; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']
import numpy as np, pandas as pd, joblib
from pathlib import Path
from sklearn.model_selection import GroupKFold
from sklearn.ensemble import RandomForestClassifier
import h7, h6, train as T
BUDGET = 2.0; OUT = h7.R/'results/rf-sosanh-20261226/model'; OUT.mkdir(parents=True, exist_ok=True)
assert not (OUT/'FROZEN.sha256').exists(), 'already frozen'
H7DIR = h7.R/'results/campaign-h7-20261222T0133Z'
with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
h6wd, _ = h6.camp_windows(h7.H6DIR.resolve(), 'H6', h6.plan_start(h7.H6DIR), h7.R/'train/clean/build')
h7wd, _ = h6.camp_windows(H7DIR.resolve(), 'H7', h6.plan_start(H7DIR), h7.R/'results/pooled-20261223/h7build')
F = [c for c in feats if c not in h7.DROP and c != 'A_pct_5xx'] + ['new_obj_popularity']
cols = [c for c in old.columns if c in h6wd.columns and c in h7wd.columns and c != 'split']
D = pd.concat([old[cols], h6wd[cols], h7wd[cols]]).reset_index(drop=True)
print(D.groupby(['camp', 'y']).size().unstack().fillna(0).astype(int).to_string(), flush=True)
MODELS = {'RF': lambda y: RandomForestClassifier(200, min_samples_leaf=5, n_jobs=4, random_state=0)}
def fit(name, d): return MODELS[name](d.y.values).fit(d[F].values.astype(float), d.y.values)
sc = lambda m, d: m.predict_proba(d[F].values.astype(float))[:, 1]
p = h6.Part(D); best = None; trace = []
for name in MODELS:
    oof = np.zeros(len(D))
    for a, b in GroupKFold(4).split(D, D.y, D.block): oof[b] = sc(fit(name, D.iloc[a]), D.iloc[b])
    for q in (.99, .995, .998, .999, .9995, .9998, .9999, .99995):
        thr = float(np.quantile(oof[p.d.y.values == 0], q))
        for k in (1, 2):
            r = p.judge(p.apply(oof > thr, k, 'ML alone')); key = (r['alerts_day'] <= BUDGET, r['caught'], -r['alerts_day'])
            trace.append(dict(model=name, q=q, k=k, thr=thr, caught=r['caught'], units=r['units'], fa=round(r['alerts_day'], 3)))
            if best is None or key > best[0]: best = (key, name, thr, k, r)
_, name, thr, k, r = best
print(f'chosen {name} k={k} thr={thr:.6f}; inner out-of-fold {r["caught"]}/{r["units"]} @ {r["alerts_day"]:.2f}/day', flush=True)
pd.DataFrame(trace).to_csv(OUT/'selection_trace.csv', index=False)
joblib.dump(dict(model=fit(name, D), name=name, features=F, thr=thr, k=k, budget=BUDGET, campaigns=sorted(D.camp.unique()),
                 n_windows=len(D), trained_utc=time.strftime('%FT%TZ', time.gmtime())), OUT/'model.joblib', compress=3)
data_hash = hashlib.sha256(pd.util.hash_pandas_object(D[['camp', 'user', 't0', 'y'] + F], index=False).values.tobytes()).hexdigest()
files = [OUT/'model.joblib', OUT/'selection_trace.csv', h7.R/'ml/final_model_rf_20261226.py', h7.R/'ml/posthoc_pooled_blockcv_rf_20261226.py',
         h7.R/'train/h7.py', h7.R/'train/h6.py', h7.R/'train/train.py', h7.R/'ml/uop_v8.py', h7.R/'ml/h5_v1.py', h7.R/'ml/features_v2.py']
frozen = {str(f.relative_to(h7.R)): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}
frozen['training_windows'] = data_hash; frozen['frozen_utc'] = time.strftime('%FT%TZ', time.gmtime())
(OUT/'FROZEN.sha256').write_text(json.dumps(frozen, indent=1)); print('FROZEN', frozen['frozen_utc'])
