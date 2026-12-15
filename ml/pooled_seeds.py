#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (14/12/2026), follow-up of pooled_models.py: 5 supervised models x 5 seeds, rule+ML, with
stricter thresholds and persistence (ML must fire on k consecutive windows). Criterion fixed before running:
ML helps iff in EVERY seed it catches >= 2 more units than the rule with <= 5 false alerts/day. All settings reported."""
from pathlib import Path
src = (Path(__file__).resolve().parent/'pooled_models.py').read_text().split("rows = []\ndef add")[0]
exec(src)

NAMES = ['MLP', 'RandomForest', 'ExtraTrees', 'XGBoost', 'HistGB']
QS, KS = [.999, .9995, .9999], [1, 2, 3]
order = d.sort_values(['camp', 'user', 'win']).index.values
s_ = d.loc[order]
follows = ((s_.camp == s_.camp.shift()) & (s_.user == s_.user.shift()) & (s_.win - s_.win.shift() == 1)).values

def persist(f, k):
    a = f[order]; run = a.copy()
    for i in range(1, k):
        prev = np.r_[np.zeros(i, bool), a[:-i]]
        ok = np.ones(len(a), bool)
        for j in range(i):
            ok &= np.r_[np.zeros(j, bool), follows[:len(a) - j]]
        run &= prev & ok
    out = np.zeros(len(f), bool); out[order] = run
    return out

rows = []
def add(model, seed, q, k, f):
    for camp in ('env2', 'H5', 'H5b'):
        m = (d.camp == camp).values
        r = u.metrics(f[m].astype(float), d[m].reset_index(drop=True), .5)
        rows.append(dict(model=model, seed=seed, q=q, k=k, camp=camp, caught=round(r['unit_recall'] * r['units']),
                         units=r['units'], alerts_day=r['false_alerts_per_day']))
    pd.DataFrame(rows).to_csv(OUT/'seeds.csv', index=False)
add('rule', 0, 0, 0, rule)
for seed in range(5):
    for name in NAMES:
        flags = {q: np.zeros(len(d), bool) for q in QS}
        for i, j in StratifiedGroupKFold(5, shuffle=True, random_state=seed).split(X, y, grp):
            oof = np.zeros(len(i))
            for a, b in GroupKFold(3).split(i, y[i], grp[i]):
                oof[b] = fit_score(name, i[a], seed)(i[b])
            sc_ = fit_score(name, i, seed)(j)
            for q in QS:
                flags[q][j] = sc_ > np.quantile(oof[y[i] == 0], q)
        for q in QS:
            for k in KS:
                add(name, seed, q, k, rule | (gate & persist(flags[q], k)))
        print('done', name, 'seed', seed, flush=True)
t = pd.DataFrame(rows)
base = t[t.model == 'rule'].set_index('camp').caught
g = t[t.model != 'rule'].groupby(['camp', 'model', 'q', 'k']).agg(caught_min=('caught', 'min'), caught_med=('caught', 'median'),
      alerts_med=('alerts_day', 'median'), alerts_max=('alerts_day', 'max')).reset_index()
g['helps'] = (g.caught_min - g.camp.map(base) >= 2) & (g.alerts_max <= 5)
g.to_csv(OUT/'seeds_summary.csv', index=False)
print('rule', base.to_dict())
print(g[g.helps].to_string(index=False) if g.helps.any() else 'no setting meets the criterion')
n = g.groupby(['model', 'q', 'k']).helps.sum()
print('\nsettings meeting the criterion in how many of 3 campaigns:\n', n[n > 0].sort_values(ascending=False).to_string())
