#!/usr/bin/env python3
"""Case-by-case view: what the rule does, what ML adds. Uses VALIDATION only (test stays locked).
1) every attack type, split by whether the history rule can see it   2) every legitimate behaviour type: share of windows flagged
3) leave one attack type out of training: can the model catch a type it never saw?"""
import sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import train as T

d, feats = T.load()
tr, va = d[d.split == 'train'], T.Part(d[d.split == 'val'])
v = va.d
att = v.y.values == 1
info = pd.DataFrame(dict(unit=v.unit[att].values, type=v.cls[att].values, rule=va.rule[att]))
u = info.groupby('unit').agg(type=('type', 'first'), rule_sees=('rule', 'any'))
detectors = {'rule': va.rule, 'any-new rule': va.new}
for f in sorted((T.HERE/'models').glob('*.joblib')):
    a = joblib.load(f)
    s = T.scores(a['model'], v[a['features']].values.astype(float))
    flag = s > a['threshold']
    if a.get('only_gap'):
        flag &= va.new & ~va.rule
    detectors[f.stem] = va.apply(flag, a['k'], a['mode'])
A, B = [], []
for name, flag in detectors.items():
    hit = pd.Series(flag[att]).groupby(v.unit[att].values).any()
    for (t, sees), g in u.groupby(['type', 'rule_sees']):
        A.append(dict(detector=name, case=f"{t} | rule {'sees' if sees else 'BLIND'}", result=f'{int(hit[g.index].sum())}/{len(g)}'))
    for c in sorted(v.cls[~att].unique()):
        m = (v.cls == c).values
        B.append(dict(detector=name, case=c, flagged_pct=round(100 * float(flag[m].mean()), 2), windows=int(m.sum())))
A, B = pd.DataFrame(A), pd.DataFrame(B)
A.to_csv(T.HERE/'results/cases_attack.csv', index=False); B.to_csv(T.HERE/'results/cases_benign.csv', index=False)
print('ATTACK UNITS caught / total (validation)\n', A.pivot(index='case', columns='detector', values='result').T.to_string())
print('\nLEGITIMATE WINDOWS flagged % (validation)\n', B.pivot(index='case', columns='detector', values='flagged_pct').T.to_string())

C = []
for kind in sorted(tr.cls[tr.y == 1].unique()):
    seen = tr[~((tr.cls == kind))]
    X, y = seen[feats].values.astype(float), seen.y.values
    for name, (make, settings, benign_only, cap) in T.MODELS.items():
        f = T.HERE/'models'/f'{name}-rule_ML.joblib'
        if benign_only or name == 'SVM' or not f.exists():
            continue
        a = joblib.load(f)
        m = make(dict(a['params']), (y == 0).sum() / max(1, y.sum())).fit(X, y)
        s = T.scores(m, v[feats].values.astype(float))
        ref = T.scores(a['model'], v[feats].values.astype(float))
        q = float((ref[~att] <= a['threshold']).mean())          # same benign quantile as the chosen model
        r = va.apply(s > np.quantile(s[~att], q), a['k'], 'rule+ML')
        units = u[u.type == kind].index
        hit = pd.Series(r[att]).groupby(v.unit[att].values).any()
        base = pd.Series(va.rule[att]).groupby(v.unit[att].values).any()
        C.append(dict(never_trained_on=kind, model=name, rule=f'{int(base[units].sum())}/{len(units)}', rule_plus_ML=f'{int(hit[units].sum())}/{len(units)}'))
        print('left out', kind, name, C[-1]['rule_plus_ML'], flush=True)
    pd.DataFrame(C).to_csv(T.HERE/'results/cases_unseen.csv', index=False)
print('\nUNSEEN ATTACK TYPE\n', pd.DataFrame(C).to_string(index=False))
