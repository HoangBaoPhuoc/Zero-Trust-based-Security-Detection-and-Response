# Summarise results/blockcv-20261223 (tier 1): totals, mean +- sd over folds, per group and per campaign. Same alert counting as train.py.
import sys, glob, json; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']
import numpy as np, pandas as pd, h6, train as T
O = 'results/blockcv-20261223'
def judge(d):
    alerts = 0
    for _, t in d[(d.y == 0) & d.flag].sort_values('t0').groupby(['camp', 'user']).t0:
        last = -np.inf
        for x in t.values:
            if x - last >= T.COOLDOWN: alerts, last = alerts + 1, x
    hit = d[d.y == 1].groupby('unit').flag.any(); days = sum(h6.covered_days(g) for _, g in d.groupby('block'))
    return int(hit.sum()), len(hit), alerts / days, days
for b in ('2', '5'):
    J = [json.load(open(f)) for f in sorted(glob.glob(f'{O}/fold*-b{b}.json'))]
    D = pd.concat([pd.read_csv(f).assign(fold=i) for i, f in enumerate(sorted(glob.glob(f'{O}/fold*-b{b}.csv.gz')))])
    rec = [j['caught']/j['units'] for j in J]; fa = [j['fa'] for j in J]
    c, n, a, d = judge(D)
    print(f'\n=== budget <= {b}/day: models {[j["model"] for j in J]}, k {[j["k"] for j in J]}')
    print(f'TOTAL {c}/{n} = {100*c/n:.1f}%  false alerts/day {a:.2f}  over {d:.1f} days | per fold recall {100*np.mean(rec):.1f} +- {100*np.std(rec):.1f}%, FA {np.mean(fa):.2f} +- {np.std(fa):.2f}')
    for name, cs in (('H5-H7 (full features)', ['H5', 'H5b', 'H6', 'H7']), ('env1/env2/v1120 (older)', ['env1', 'env2', 'v1120'])):
        c, n, a, d = judge(D[D.camp.isin(cs)]); print(f'  {name}: {c}/{n} = {100*c/n:.1f}%  FA/day {a:.2f}  ({d:.1f} days)')
    for cp, g in D.groupby('camp'):
        c, n, a, d = judge(g); print(f'    {cp}: {c}/{n}  FA/day {a:.2f}')
    y = D[D.y == 1]; print('  by attack type:', {k.split(':')[1]: f"{int(v.groupby('unit').flag.any().sum())}/{v.unit.nunique()}" for k, v in y.groupby('cls')})
    fp = D[(D.y == 0) & D.flag].cls.value_counts(); print('  false windows by benign scenario:', fp.to_dict())
