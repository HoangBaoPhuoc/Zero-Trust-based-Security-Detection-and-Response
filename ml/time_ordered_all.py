#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (15/12/2026): train on ALL data collected earlier, test on later data.
  A: train env2                      -> test H5 (all parts)
  B: train env2 + H5 + H5b train     -> test H5b test
rule+ML, threshold 99.9th pct of out-of-fold benign, ML must fire on k consecutive windows. All settings reported."""
from pathlib import Path
src = (Path(__file__).resolve().parent/'pooled_models.py').read_text().split("rows = []\ndef add")[0]
exec(src)
NAMES = list(MODELS)   # all 10: each one's contribution on top of the rule
SPLITS = {'A env2->H5': (d.camp == 'env2', d.camp == 'H5'),
          'B all->H5b test': ((d.camp != 'H5b') | (d.part == 'train'), (d.camp == 'H5b') & (d.part == 'test'))}

def persist(f, te, k):
    o = te.sort_values(['user', 'win']).index.values
    s_ = te.loc[o]
    follows = ((s_.user == s_.user.shift()) & (s_.win - s_.win.shift() == 1)).values
    a = f[o]; run = a.copy(); chain = np.ones(len(a), bool)
    for i in range(1, k):
        chain &= np.r_[np.zeros(i - 1, bool), follows[:len(a) - i + 1]]
        run &= np.r_[np.zeros(i, bool), a[:-i]] & chain
    out = np.zeros(len(f), bool); out[o] = run
    return out

rows = []
for split, (trm, tem) in SPLITS.items():
    i, j = np.where(trm.values)[0], np.where(tem.values)[0]
    te = d.iloc[j].reset_index(drop=True)
    R, G = rule[j], gate[j]
    r = u.metrics(R.astype(float), te, .5)
    rows.append(dict(split=split, model='rule', k=0, seed=0, caught=round(r['unit_recall'] * r['units']), units=r['units'], alerts=r['false_alerts_per_day']))
    print(split, 'train', len(i), 'attack', int(y[i].sum()), '| test', len(j), flush=True)
    for seed in range(5):
        for name in NAMES:
            oof = np.zeros(len(i))
            for a, b in GroupKFold(3).split(i, y[i], grp[i]):
                oof[b] = fit_score(name, i[a], seed)(i[b])
            raw = fit_score(name, i, seed)(j) > np.quantile(oof[y[i] == 0], .999)
            for k in (1, 2, 3):
                for mode, f in (('rule+ML', R | (G & persist(raw, te, k))), ('ML alone', persist(raw, te, k))):
                    r = u.metrics(f.astype(float), te, .5)
                    rows.append(dict(split=split, model=name + ' | ' + mode, k=k, seed=seed, caught=round(r['unit_recall'] * r['units']),
                                     units=r['units'], alerts=r['false_alerts_per_day']))
            pd.DataFrame(rows).to_csv(OUT/'time_ordered_all.csv', index=False)
            print('done', split, name, seed, flush=True)
t = pd.DataFrame(rows)
print(t.groupby(['split', 'model', 'k']).agg(caught_min=('caught', 'min'), caught_max=('caught', 'max'), units=('units', 'first'),
      alerts_med=('alerts', 'median'), alerts_max=('alerts', 'max')).round(2).to_string())
