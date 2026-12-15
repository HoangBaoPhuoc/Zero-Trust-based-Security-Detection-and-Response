#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (15/12/2026): train ML on labels taken from PDP verdicts only (no attack labels), test with verdicts
assumed missing. Train label: foreign in window -> 1; every request `owner` -> 0; any unknown (and no foreign) -> dropped.
Splits A (env2->H5) and B (env2+H5+H5b train -> H5b test). RF and XGBoost, features base (no PDP), threshold 99.9th pct of
out-of-fold negatives, k = 1,2,3, 5 seeds. Same setup trained on true labels for comparison. All settings reported."""
from pathlib import Path
src = (Path(__file__).resolve().parent/'pooled_models.py').read_text().split("rows = []\ndef add")[0]
exec(src)
RES = u.REPO/'results/pdp-labels'; RES.mkdir(exist_ok=True)
truth = d.y.values.copy()
foreign = (d.pdp_foreign_any > 0).values
usable = foreign | (d.pdp_unknown_count == 0).values
pdp = foreign.astype(int)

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

SPLITS = {'A env2->H5': ((d.camp == 'env2').values, (d.camp == 'H5').values),
          'B all->H5b test': (((d.camp != 'H5b') | (d.part == 'train')).values, ((d.camp == 'H5b') & (d.part == 'test')).values)}
rows = []
for split, (trm, tem) in SPLITS.items():
    j = np.where(tem)[0]
    te = d.iloc[j].reset_index(drop=True); te['y'] = truth[j]
    R, G = rule[j], gate[j]
    r = u.metrics(R.astype(float), te, .5)
    rows.append(dict(split=split, labels='-', model='rule', k=0, seed=0, caught=round(r['unit_recall'] * r['units']), units=r['units'], alerts=r['false_alerts_per_day']))
    for labels in ('pdp', 'true'):
        keep = trm & usable if labels == 'pdp' else trm
        y = pdp if labels == 'pdp' else truth          # fit_score reads the global y
        i = np.where(keep)[0]
        print(split, labels, 'train', len(i), 'pos', int(y[i].sum()), 'true attack among pos', int(truth[i][y[i] == 1].sum()),
              'true attack among neg', int(truth[i][y[i] == 0].sum()), flush=True)
        for seed in range(5):
            for name in ('RandomForest', 'XGBoost'):
                oof = np.zeros(len(i))
                for a, b in GroupKFold(3).split(i, y[i], grp[i]):
                    oof[b] = fit_score(name, i[a], seed)(i[b])
                raw = fit_score(name, i, seed)(j) > np.quantile(oof[y[i] == 0], .999)
                for k in (1, 2, 3):
                    p = persist(raw, te, k)
                    for mode, f in (('rule+ML', R | (G & p)), ('ML alone', p)):
                        r = u.metrics(f.astype(float), te, .5)
                        rows.append(dict(split=split, labels=labels, model=name + ' | ' + mode, k=k, seed=seed,
                                         caught=round(r['unit_recall'] * r['units']), units=r['units'], alerts=r['false_alerts_per_day']))
        pd.DataFrame(rows).to_csv(RES/'results.csv', index=False)
t = pd.DataFrame(rows)
print(t.groupby(['split', 'labels', 'model', 'k']).agg(caught=('caught', 'median'), units=('units', 'first'),
      alerts=('alerts', 'median'), alerts_max=('alerts', 'max')).round(1).to_string())
