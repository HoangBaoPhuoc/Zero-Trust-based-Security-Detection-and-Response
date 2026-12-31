# EXPLORATORY: shortcut check, activity-only versus user-object-relation-only features.
# EXPLORATORY 22/12/2026: ML alone, leave one whole campaign out. Real logs only, no H7 data. Same model, features and threshold rule as train/h7.py.
# Threshold: out-of-fold on the H5-era campaigns that remain in training (<= 5 false alerts/day), never from the held-out campaign.
# Run from repo root: ml-venv/bin/python ml/posthoc_leave_one_campaign_20261222.py <campaign> <out dir>
import sys, io, contextlib, json; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']
import numpy as np, pandas as pd
from pathlib import Path
from sklearn.model_selection import GroupKFold
import h7, h6, train as T
held, out, SUB = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
wd, _ = h6.camp_windows(h7.H6DIR.resolve(), 'H6', h6.plan_start(h7.H6DIR), h7.R/'train/clean/build')
F = [c for c in feats if c not in h7.DROP] + ['new_obj_popularity']
REL = ['A_n_obj', 'A_n_obj_new', 'A_frac_obj_new', 'uniq_obj_30m', 'uniq_vs_own_base', 'max_popularity', 'new_user_object_pair_count', 'new_obj_popularity']
cols = [c for c in old.columns if c in wd.columns and c != 'split']
D = pd.concat([old[cols], wd[cols]]).reset_index(drop=True)
USE = {'relation': REL, 'activity': [c for c in F if c not in REL], 'activity-noratio': [c for c in F if c not in REL + ['obj_req_ratio']], 'all-noratio': [c for c in F if c != 'obj_req_ratio']}[SUB]
tr, te = D[D.camp != held].reset_index(drop=True), h6.Part(D[D.camp == held])
def fit(d): m = h7.model(d.y.values); m.set_params(n_jobs=2); return m.fit(d[USE].values.astype(float), d.y.values)
sc = lambda m, d: m.predict_proba(d[USE].values.astype(float))[:, 1]
oof = np.zeros(len(tr))
for a, b in GroupKFold(5).split(tr, tr.y, tr.block): oof[b] = sc(fit(tr.iloc[a]), tr.iloc[b])
era = tr.camp.isin(['H5', 'H5b', 'H6']).values; p = h6.Part(tr[era]); s = oof[era]; best = None
for q in (.99, .995, .998, .999, .9995, .9998, .9999):
    thr = float(np.quantile(s[p.d.y.values == 0], q))
    for k in (1, 2):
        r = p.judge(p.apply(s > thr, k, 'ML alone')); key = (r['alerts_day'] <= 5, r['caught'], round(r['f1'], 4), -r['alerts_day'])
        if best is None or key > best[0]: best = (key, thr, k)
f = te.apply(sc(fit(tr), te.d) > best[1], best[2], 'ML alone'); r, h = te.judge(f), te.judge(te.rule)
g = te.d[te.d.y == 1].assign(f=f[te.d.y.values == 1]).groupby('cls'); per = {c.split(':')[1]: f"{int(x.groupby('unit').f.any().sum())}/{x.unit.nunique()}" for c, x in g}
json.dump(dict(camp=held, subset=SUB, feats=USE, days=round(te.days, 2), caught=r['caught'], units=r['units'], fa=round(r['alerts_day'], 2), prec=round(r['precision'], 3), rule_caught=h['caught'], rule_fa=round(h['alerts_day'], 2), **per), open(out/f'sub-{SUB}-{held}.json', 'w'))
