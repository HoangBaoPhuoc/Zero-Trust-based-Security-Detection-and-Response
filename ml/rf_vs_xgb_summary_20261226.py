# RF vs XGB, same folds, same windows (plan: results/rf-sosanh-20261226/KE-HOACH.md). Alert counting as posthoc_blockcv_summary_xgb_20261223.py.
import sys, glob, json; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']
import numpy as np, pandas as pd, h6, train as T
from scipy.stats import binomtest
O = 'results/rf-sosanh-20261226'; SRC = {'XGBoost': 'results/blockcv-20261223/xgb-fold{}-b2', 'RandomForest': O + '/rf-fold{}-b2'}
def judge(d):
    alerts = 0
    for _, t in d[(d.y == 0) & d.flag].sort_values('t0').groupby(['camp', 'user']).t0:
        last = -np.inf
        for x in t.values:
            if x - last >= T.COOLDOWN: alerts, last = alerts + 1, x
    hit = d[d.y == 1].groupby('unit').flag.any(); days = sum(h6.covered_days(g) for _, g in d.groupby('block'))
    return dict(caught=int(hit.sum()), units=len(hit), alerts=alerts, days=round(days, 2), per_day=round(alerts/days, 2))
D, R = {}, {}
for m, p in SRC.items():
    D[m] = d = pd.concat([pd.read_csv(p.format(i) + '.csv.gz').assign(fold=i) for i in range(5)], ignore_index=True)
    J = [json.load(open(p.format(i) + '.json')) for i in range(5)]
    R[m] = dict(total=judge(d), folds=[f"{j['caught']}/{j['units']} @{j['fa']}" for j in J], k=[j['k'] for j in J], camp={c: judge(g) for c, g in d.groupby('camp')},
                H5_H7=judge(d[d.camp.isin(['H5', 'H5b', 'H6', 'H7'])]), kind={c.split(':')[1]: f"{int(g.groupby('unit').flag.any().sum())}/{g.unit.nunique()}" for c, g in d[d.y == 1].groupby('cls')},
                false_windows=d[(d.y == 0) & d.flag].cls.value_counts().to_dict())
K = ['camp', 'user', 't0', 'block', 'y', 'fold']; assert D['XGBoost'][K].equals(D['RandomForest'][K]), 'windows or folds differ'
h = {m: d[d.y == 1].groupby(['camp', 'unit']).flag.any() for m, d in D.items()}; a, b = h['XGBoost'], h['RandomForest']
ox, orf = int((a & ~b).sum()), int((b & ~a).sum()); R['paired'] = dict(both=int((a & b).sum()), only_xgb=ox, only_rf=orf, neither=int((~a & ~b).sum()), mcnemar_exact_p=round(binomtest(ox, ox + orf).pvalue, 4) if ox + orf else 1.0)
json.dump(R, open(O + '/tong-hop.json', 'w'), indent=1); print(json.dumps(R, indent=1))
