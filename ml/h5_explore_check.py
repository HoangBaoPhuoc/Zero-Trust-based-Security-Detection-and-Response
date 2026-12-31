#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC: sanity checks on the hybrid result of h5_explore.py (what ML keys on; non-ML equivalents)."""
import contextlib, io, runpy
from pathlib import Path
import numpy as np, pandas as pd
with contextlib.redirect_stdout(io.StringIO()):
    g = runpy.run_path(str(Path(__file__).with_name('h5_explore.py')))
fit, te, rule, unseen, SUP, SETS, row, scores, h = (g[k] for k in ('fit', 'te', 'rule', 'unseen', 'SUP', 'SETS', 'row', 'scores', 'h'))
cols = SETS['base']
X, y = fit[cols], fit.y.values
oof, st = scores(SUP['RandomForest'], cols, False)
thr = np.quantile(oof[y == 0], .999)
m = SUP['RandomForest']().fit(X.values.astype(float), y)
imp = pd.Series(m.feature_importances_, index=cols).sort_values(ascending=False).head(8)
print('== RF importances\n', imp.round(3).to_string())
extra = te[(te.y == 1) & unseen(te) & (st > thr)]
ben = te[(te.y == 0) & unseen(te)]
print('\n== medians: test attack windows added by ML vs benign unseen-object windows', len(extra), len(ben))
print(pd.DataFrame({'attack': extra[imp.index].median(), 'benign_unseen': ben[imp.index].median()}).round(3).to_string())

# one feature, one threshold, same gate and same quantile as ML; feature and direction chosen on train+val only
res = []
for c in cols:
    for sign in (1, -1):
        v, vt = sign * fit[c].values.astype(float), sign * te[c].values.astype(float)
        t = np.quantile(v[y == 0], .999)
        ff, ft = rule(fit) | (unseen(fit) & (v > t)), rule(te) | (unseen(te) & (vt > t))
        a, b = row(('' if sign > 0 else '-') + c, 'one', 'rule+1feat', '999', fit, ff), row(c, 'one', '', '999', te, ft)
        res.append(dict(feature=a['model'], tv_units=a['unit_recall'], tv_alerts=a['alerts_day'], tv_recall=a['recall'],
                        test_units=b['unit_recall'], test_alerts=b['alerts_day'], test_recall=b['recall']))
r = pd.DataFrame(res).sort_values(['tv_units', 'tv_alerts', 'tv_recall'], ascending=[False, True, False], kind='stable')
print('\n== rule + ONE feature, ranked on train+val\n', r.head(8).round(3).to_string(index=False))
print('\nbest possible on test (not a selection):\n', r.sort_values(['test_units', 'test_alerts'], ascending=[False, True]).head(5).round(3).to_string(index=False))

# does the ML part survive without the groups of features it leans on?
for name, drop in (('no timing/volume', [c for c in cols if any(k in c.lower() for k in ('time', 'iat', 'rate', 'gap', 'bytes', 'rt', 'req', 'interval', 'dur'))]),
                   ('no top-3', list(imp.index[:3]))):
    keep = [c for c in cols if c not in drop]
    o, s = scores(SUP['RandomForest'], keep, False)
    t = np.quantile(o[y == 0], .999)
    a = row(name, str(len(keep)), 'rule+ML', '999', te, rule(te) | (unseen(te) & (s > t)))
    print(f"\nablation {name}: {len(keep)} features kept -> unit_recall {a['unit_recall']}, alerts/day {a['alerts_day']:.2f}; dropped {drop}")

# stress test (simulation, NOT measured data): the attack hides inside the account's normal activity.
# Each unseen-object attack window keeps its object features and receives the traffic features of a random ordinary
# benign test window added on top (counts and bytes summed; ratios/entropy/timing taken from the benign window).
rng = np.random.RandomState(0)
m = SUP['RandomForest']().fit(X.values.astype(float), y)
pool = te[(te.y == 0) & te.cls.str.startswith('bg:')]
traffic = [c for c in cols if c.startswith('A_') and 'obj' not in c]
add = {'A_n_req', 'A_bytes_sum'}
hits = []
for seed in range(50):
    d = te[te.y == 1].copy()
    b = pool.sample(len(d), replace=True, random_state=seed)
    for c in traffic:
        d[c] = d[c].values + b[c].values if c in add else b[c].values
    f = rule(d) | (unseen(d) & (m.predict_proba(d[cols].values.astype(float))[:, 1] > thr))
    hits.append((pd.Series(f, index=d.index).groupby(d.unit).any().sum(), f.mean()))
u_, w_ = np.array(hits).T
print(f'\nSTRESS (attack mixed with normal traffic, 50 draws): units caught mean {u_.mean():.1f}/20, range {u_.min():.0f}-{u_.max():.0f}; window recall {w_.mean():.3f} (rule alone: 16/20, 0.583)')

# does the attacking account have any normal traffic of its own around each attack unit?
import json
wd, http, ut = g['wd'], g['http'], g['ut']
bgusers = sorted(wd[wd.cls.str.startswith('bg:')].user.unique())
atk = {r['request_id'] for r in map(json.loads, open(g['u'].CAMPAIGN / 'attacks-supp/adapter/requests.jsonl'))}
inside, around = [], []
for r in ut.itertuples():
    q = http[(http.user == r.actor) & ~http.req_id.isin(atk)]
    inside.append(q.ts.between(r.u_start, r.u_end).sum() / max(1, r.u_end - r.u_start) * 60)
    around.append(q.ts.between(r.u_start - 7200, r.u_start - 3600).sum() / 60)
print(f'\nactors {sorted(ut.actor.unique())}\nbackground users {bgusers}')
print(f'non-attack requests/min of the attacking account: during unit {np.median(inside):.2f}, one-two hours before {np.median(around):.2f}')
