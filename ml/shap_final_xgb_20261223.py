# SHAP 23/12/2026 for the frozen final model train/final-xgb-20261223 (read only, never refit).
# TreeSHAP = XGBoost pred_contribs (exact for trees). Explains the model on its 7-campaign training windows: this
# describes what the model relies on, it is NOT a performance number. Also checks that the frozen hash still matches.
# Run from repo root: ~/ml-venv/bin/python ml/shap_final_xgb_20261223.py
import sys, io, contextlib, json, hashlib; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']
import numpy as np, pandas as pd, joblib
from pathlib import Path
from xgboost import DMatrix
import h7, h6, train as T
M = h7.R/'train/final-xgb-20261223'; OUT = h7.R/'results/shap-final-xgb-20261223'; OUT.mkdir(parents=True, exist_ok=True)
fr = json.loads((M/'FROZEN.sha256').read_text())
assert hashlib.sha256((M/'model.joblib').read_bytes()).hexdigest() == fr['train/final-xgb-20261223/model.joblib'], 'model changed'
B = joblib.load(M/'model.joblib'); F = B['features']
H7DIR = h7.R/'results/campaign-h7-20261222T0133Z'
with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
h6wd, _ = h6.camp_windows(h7.H6DIR.resolve(), 'H6', h6.plan_start(h7.H6DIR), h7.R/'train/clean/build')
h7wd, _ = h6.camp_windows(H7DIR.resolve(), 'H7', h6.plan_start(H7DIR), h7.R/'results/pooled-20261223/h7build')
cols = [c for c in old.columns if c in h6wd.columns and c in h7wd.columns and c != 'split']
D = pd.concat([old[cols], h6wd[cols], h7wd[cols]]).reset_index(drop=True)
assert hashlib.sha256(pd.util.hash_pandas_object(D[['camp', 'user', 't0', 'y'] + F], index=False).values.tobytes()).hexdigest() == fr['training_windows'], 'data differs from training'
c = B['model'].get_booster().predict(DMatrix(D[F].values.astype(float), feature_names=None), pred_contribs=True)[:, :-1]
S = pd.DataFrame(c, columns=F); y = D.y.values == 1; hb = D.cls.str.startswith('HB:').values & ~y
t = pd.DataFrame({'all windows': S.abs().mean(), 'attack windows': S[y].abs().mean(), 'hard-benign windows': S[hb].abs().mean(),
                  'mean SHAP on attack (signed)': S[y].mean()}).sort_values('attack windows', ascending=False).round(3)
grp = {f: ('activity' if f.startswith('A_') and f not in ('A_n_obj', 'A_n_obj_new', 'A_frac_obj_new') else 'user-object relation') for f in F}
t.insert(0, 'group', [grp[f] for f in t.index])
share = S[y].abs().sum().groupby(grp).sum(); share = (100*share/share.sum()).round(1)
t.to_csv(OUT/'shap_final_xgb.csv'); print(t.to_string()); print('\nshare of attack-window |SHAP| by group (%):', share.to_dict())
print('windows', len(D), 'attack', int(y.sum()), 'hard-benign', int(hb.sum()))
