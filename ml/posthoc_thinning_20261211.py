#!/usr/bin/env python3
"""POST-HOC (11/12/2026, after `final`): (1) evidence thinning over ALL objects that carry a verdict (uop_v8.thinning only
masks objects ever read as `foreign`); (2) one-feature new-object baselines. Reads results/uop-v8-analysis, never writes
into final/. Models, hyper-parameters, split and thresholds are those of the final run."""
import json, numpy as np, pandas as pd
import uop_v8 as u

OUT = u.OUT / 'posthoc-20261211'; OUT.mkdir(exist_ok=True)
wd, _, _ = u.build(True)
fit = wd[wd.part.isin(['train', 'val'])].reset_index(drop=True)
te = wd[wd.part == 'test'].reset_index(drop=True)
hp = json.load(open(u.OUT / 'selection.json'))['hp']
COLS = ['foreign_reqs', 'owner_reqs', 'foreign_reqs_rec', 'owner_reqs_rec']
objs = np.array(sorted({o for d in (fit, te) for c in COLS for s in d[c].dropna() for o in str(s).split('|') if o}))
SIMPLE = ('new_user_object_pair_count', 'A_frac_obj_new')
rows = []


def add(p, rep, st, model, s, s_fit, t, d):
    for tn, q in (('99', .99), ('99.9', .999)):
        thr = 0.5 if s_fit is None else np.quantile(s_fit, q)
        r = u.metrics(s, d, thr)
        rows.append(dict(p_masked=p, rep=rep, set=st, model=model, threshold=tn, thr_value=thr,
                         **{k: r[k] for k in ('unit_recall', 'false_alerts_per_day', 'recall', 'FPR')}))
        if s_fit is None:
            break


# mask-independent: ML without PDP features, and one-feature rules
ml = {}
for mn in u.CASCADE_MODELS:
    fn, sf = u.fit_score(mn, hp[f'A+UOP_noPDP|{mn}'], fit, u.SETS['A+UOP_noPDP'])
    ml[mn] = (sf, fn(fit), fn(te))
    add(-1, 0, 'ML_alone', mn, fn(te), sf, fit, te)
for f in SIMPLE:
    x_fit, x_te = fit[f].values.astype(float), te[f].values.astype(float)
    ml['rule:' + f] = (None, x_fit, x_te)
    add(-1, 0, 'single', f, x_te, x_fit[(fit.y == 0).values], fit, te)
    add(-1, 0, 'single>0', f, (x_te > 0).astype(float), None, fit, te)

for p in u.THIN:
    for rep in range(u.THIN_REPS if 0 < p < 1 else 1):
        rng = np.random.RandomState(7000 + rep)
        masked = set(objs[rng.rand(len(objs)) < p]) if p < 1 else set(objs)
        f2, t2 = u.thin(fit, masked), u.thin(te, masked)
        for rn, rf in u.RULES.items():
            add(p, rep, 'RULE', rn, rf(t2), None, f2, t2)
        for mn, (_, m_fit, m_te) in ml.items():
            s, sf = u.cascade(m_te, t2, m_fit, f2, True)
            add(p, rep, 'CASCADE_rec', mn, s, sf, f2, t2)
    print('p', p, flush=True)
r = pd.DataFrame(rows)
r.to_csv(OUT / 'thinning_all_objects_raw.csv', index=False)
a = r.groupby(['set', 'model', 'threshold', 'p_masked'], sort=False)[['unit_recall', 'false_alerts_per_day', 'recall', 'FPR', 'thr_value']].mean().round(3).reset_index()
a.to_csv(OUT / 'thinning_all_objects.csv', index=False)
print('objects', len(objs))
print(a.to_string(index=False))
