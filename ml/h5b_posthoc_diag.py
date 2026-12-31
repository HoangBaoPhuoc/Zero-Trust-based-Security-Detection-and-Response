#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (14/12/2026), written after H5b was scored once by h5b_confirm.py: why the primary hybrid
missed units, and seed stability of the pre-declared secondary (refit with H5b train). Writes results/h5b-posthoc."""
import sys, types
from pathlib import Path
repo = Path(__file__).resolve().parents[1]; S = repo/'results/h5b-posthoc'; S.mkdir(parents=True, exist_ok=True)
src = (repo/'ml/h5b_confirm.py').read_text()
src = src.split("OUT.mkdir(parents=True, exist_ok=True)\nres.to_csv")[0]
src = src.replace("OUT = u.REPO / ('results/h5b-check' if a.check_on_old else 'results/h5b-confirm')", f"OUT = Path({str(S/'diag')!r})")
sys.path.insert(0, str(repo/'ml'))
sys.argv = ['x', '--campaign', 'results/campaign-h5b-20261213T0827Z']
g = {'__file__': str(repo/'ml/h5b_confirm.py'), '__name__': 'diag'}
exec(compile(src, 'h5b', 'exec'), g)
globals().update(g)
import numpy as np, pandas as pd
pd.set_option('display.width', 250)
both = pd.concat([fit_old, train_new]).reset_index(drop=True)
print('train_new attack windows', int(train_new.y.sum()), 'units', train_new[train_new.y==1].unit.nunique(), '| old attack windows', int(fit_old.y.sum()))
def units(f):
    d = te[te.y == 1]; return pd.Series(f[d.index], index=d.index).groupby(d.unit).any()
missed = units(rule(te)); missed = missed[~missed].index.tolist()
print('rule misses units', missed)
print('\n== feature medians: missed-unit windows with gated new object / benign gated / old attack gated')
m = te[te.unit.isin(missed) & gate(te)]
print(pd.DataFrame({'missed_test': m[cols].median(), 'benign_test': te[(te.y==0)&gate(te)][cols].median(),
  'attack_H5train': fit_old[(fit_old.y==1)&gate(fit_old)][cols].median(), 'attack_H5btrain': train_new[(train_new.y==1)&gate(train_new)][cols].median(),
  'benign_H5train': fit_old[(fit_old.y==0)&gate(fit_old)][cols].median()}).round(3).to_string())
def run(fit, seed):
    mk = lambda y: RandomForestClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=seed)
    f = rule(te) | (gate(te) & model(fit, mk))
    r = u.metrics(f.astype(float), te, .5); return int(units(f).sum()), round(float(r['false_alerts_per_day']), 2)
for name, fit in (('H5 only (primary)', fit_old), ('H5 + H5b train', both), ('H5b train only', train_new.reset_index(drop=True))):
    try: print(name, [run(fit, s) for s in range(10)])
    except Exception as e: print(name, 'ERR', e)
