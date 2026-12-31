# POST-HOC 23/12/2026, after H7 was scored once. ML alone, NO rules. Real logs only: 7 campaigns pooled
# (env1, env2, v1120, H5, H5b, H6, H7 whole campaign). Split by whole campaign, never by row.
# loco <camp>: train on the other 6. forward <camp>: train only on campaigns that started earlier.
# Same model/features/threshold rule as train/h7.py (no size, no response time). Threshold chosen out-of-fold
# on the training campaigns only (<= 5 false alerts/day), never on the held-out one.
# Run from repo root: ~/ml-venv/bin/python ml/posthoc_pooled_20261223.py <loco|forward> <camp> <out dir> [noratio]
import sys, io, contextlib, json; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']
import numpy as np, pandas as pd
from pathlib import Path
from sklearn.model_selection import GroupKFold
import h7, h6, train as T
mode, held, out = sys.argv[1], sys.argv[2], Path(sys.argv[3]); noratio = 'noratio' in sys.argv[4:]
H7DIR = h7.R/'results/campaign-h7-20261222T0133Z'
with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
h6wd, _ = h6.camp_windows(h7.H6DIR.resolve(), 'H6', h6.plan_start(h7.H6DIR), h7.R/'train/clean/build')
h7wd, _ = h6.camp_windows(H7DIR.resolve(), 'H7', h6.plan_start(H7DIR), out/'h7build')
F = [c for c in feats if c not in h7.DROP] + ['new_obj_popularity']
if noratio: F = [c for c in F if c != 'obj_req_ratio']
cols = [c for c in old.columns if c in h6wd.columns and c in h7wd.columns and c != 'split']
D = pd.concat([old[cols], h6wd[cols], h7wd[cols]]).reset_index(drop=True)
start = D.groupby('camp').t0.min().sort_values()
if mode == 'loco': tr = D[D.camp != held]
else: tr = D[D.camp.isin(start.index[start < start[held]])]
assert len(tr) and tr.camp.nunique() >= 1, 'nothing to train on'
tr, te = tr.reset_index(drop=True), h6.Part(D[D.camp == held])
def fit(d): m = h7.model(d.y.values); m.set_params(n_jobs=2); return m.fit(d[F].values.astype(float), d.y.values)
sc = lambda m, d: m.predict_proba(d[F].values.astype(float))[:, 1]
oof = np.zeros(len(tr)); g = GroupKFold(min(5, tr.block.nunique()))
for a, b in g.split(tr, tr.y, tr.block): oof[b] = sc(fit(tr.iloc[a]), tr.iloc[b])
era = tr.camp.isin(['H5', 'H5b', 'H6', 'H7']).values.copy()
if not era.any(): era[:] = True
p = h6.Part(tr[era]); s = oof[era]; best = None
for q in (.99, .995, .998, .999, .9995, .9998, .9999):
    thr = float(np.quantile(s[p.d.y.values == 0], q))
    for k in (1, 2):
        r = p.judge(p.apply(s > thr, k, 'ML alone')); key = (r['alerts_day'] <= 5, r['caught'], round(r['f1'], 4), -r['alerts_day'])
        if best is None or key > best[0]: best = (key, thr, k)
f = te.apply(sc(fit(tr), te.d) > best[1], best[2], 'ML alone'); r = te.judge(f)
y = te.d.y.values == 1
per = {c.split(':')[1]: f"{int(x.groupby('unit').f.any().sum())}/{x.unit.nunique()}" for c, x in te.d[y].assign(f=f[y]).groupby('cls')}
fp = {'FP ' + c: int((f & (te.d.cls == c).values).sum()) for c in sorted(te.d.cls[~y].unique())}
res = dict(mode=mode, camp=held, noratio=noratio, train=sorted(tr.camp.unique()), days=round(te.days, 2), caught=r['caught'], units=r['units'],
           fa=round(r['alerts_day'], 2), prec=round(r['precision'], 3), recall_win=round(r['recall'], 3), **per, **fp)
json.dump(res, open(out/f"{mode}-{held}{'-noratio' if noratio else ''}.json", 'w')); print(res)
