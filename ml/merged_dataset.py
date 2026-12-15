#!/usr/bin/env python3
"""EXPLORATORY (15/12/2026): one merged dataset of all 5 campaigns (env2, H5, H5b, env1, v8-20261120), shuffled by 2 h blocks
(attack unit kept whole), 70% train / 30% test stratified by window type; 10 models. All data had been seen before except
that v1120 was opened today. Threshold 99.9th pct of out-of-fold train benign; k = 1, 2 (k=2 primary); 3 seeds."""
from pathlib import Path
HERE = Path(__file__).resolve().parent
src = (HERE/'pooled_models.py').read_text().split("rows = []\ndef add")[0]
exec(src)
from sklearn.metrics import average_precision_score
RES = u.REPO/'results/merged'
def load(path, out, bounds, camp):
    u.uop_windows, u.boundaries = orig_windows, orig_bounds
    h.setup(path, out, bounds)
    return u.build(final=True)[0].assign(camp=camp)
e = load(OUT/'env1-shim', OUT/'env1', dict(T_EVAL=0, T_VAL=4e9, T_TEST=4e9), 'env1')
e = e[e.part.isin(['train', 'val', 'test'])]
C = u.REPO/'results/campaign-v8-20261120T0133Z'
ch = [json.loads(l) for p in ('bg', 'bg2') for l in open(C/p/'chunks.jsonl')]
t0_ = min(c['t_start'] for c in ch if c['status'] == 'valid')
v = load(u.REPO/'results/confirm-v8-1120/shim', u.REPO/'results/confirm-v8-1120/build', dict(T_EVAL=0, T_VAL=4e9, T_TEST=4e9), 'v1120')
v = v[v.t0 >= t0_ + 7200]
d = pd.concat([d, e, v]).reset_index(drop=True)
d = d[d.cls != 'context'].reset_index(drop=True)
d['unit'] = np.where(d.y == 1, d.camp + ':' + d.unit.astype(str), None)
start = d.t0.where(d.y == 0, d.groupby(d.unit.fillna('-')).t0.transform('min'))
d['block'] = d.camp + '_' + (start // 7200).astype(int).astype(str)
grp = pd.factorize(d.block)[0]
d['split'] = 'train'
for n, (_, te_) in enumerate(StratifiedGroupKFold(10, shuffle=True, random_state=0).split(d, d.cls, grp)):
    if n < 3:
        d.loc[te_, 'split'] = 'test'
keep = ['camp', 'user', 't0', 'win', 'block', 'unit', 'cls', 'y', 'split', 'new_user_object_pair_count', 'new_obj_popularity'] + list(cols)
keep = list(dict.fromkeys(keep))
d[keep].to_csv(u.REPO/'ml-dataset/kltn-merged-20261215.csv.gz', index=False)
print(d.groupby(['split', 'cls']).size().unstack(0).fillna(0).astype(int).to_string())
print(d[d.y == 1].groupby(['split', 'cls']).unit.nunique().unstack(0).fillna(0).astype(int).to_string(), flush=True)

X, y = d[cols].values.astype(float), d.y.values
new = (d.new_user_object_pair_count > 0).values
rule = new & (d.new_obj_popularity >= 1).values
gate = new & ~rule
i, j = np.where(d.split == 'train')[0], np.where(d.split == 'test')[0]
te = d.iloc[j].reset_index(drop=True)
days = te.block.nunique() * 2 / 24
o = te.sort_values(['camp', 'user', 'win']).index.values
s_ = te.loc[o]
follows = ((s_.camp == s_.camp.shift()) & (s_.user == s_.user.shift()) & (s_.win - s_.win.shift() == 1)).values

def persist(f, k):
    if k == 1:
        return f
    a = f[o]; out = np.zeros(len(f), bool); out[o] = a & np.r_[False, a[:-1]] & follows
    return out

rows = []
def add(model, mode, k, seed, f, ap=np.nan):
    yt = te.y.values
    nb = te[(yt == 0) & f].sort_values(['camp', 'user', 't0'])
    alerts = sum(u.alerts_with_cooldown(g) for _, g in nb.groupby('camp'))
    tp, fp = int((f & (yt == 1)).sum()), int((f & (yt == 0)).sum())
    att = te[yt == 1].assign(flag=f[yt == 1]).groupby(['unit', 'cls']).flag.any().reset_index()
    att = att.groupby('unit').agg(flag=('flag', 'any'), cls=('cls', 'first'))
    r = dict(model=model, mode=mode, k=k, seed=seed, caught=int(att.flag.sum()), units=len(att), alerts_day=alerts / days,
             precision=tp / max(1, tp + fp), recall=tp / max(1, int(yt.sum())), pr_auc=ap)
    r['f1'] = 2 * r['precision'] * r['recall'] / max(1e-9, r['precision'] + r['recall'])
    for c, g in att.groupby('cls'):
        r['units|' + c] = f'{int(g.flag.sum())}/{len(g)}'
    for c in sorted(te.cls[yt == 0].unique()):
        r['FPR|' + c] = float(f[(te.cls == c).values].mean())
    rows.append(r)

add('rule history', 'rule', 0, 0, rule[j])
add('rule any-new', 'rule', 0, 0, new[j])
for name in MODELS:
    for seed in range(3):
        oof = np.zeros(len(i))
        for a, b in GroupKFold(3).split(i, y[i], grp[i]):
            oof[b] = fit_score(name, i[a], seed)(i[b])
        s = fit_score(name, i, seed)(j)
        raw = s > np.quantile(oof[y[i] == 0], .999)
        for k in (1, 2):
            add(name, 'ML alone', k, seed, persist(raw, k), average_precision_score(y[j], s))
            add(name, 'rule+ML', k, seed, rule[j] | (gate[j] & persist(raw, k)), average_precision_score(y[j], s))
        pd.DataFrame(rows).to_csv(RES/'results.csv', index=False)
        print('done', name, seed, flush=True)
t = pd.DataFrame(rows)
main = t[t.k.isin([0, 2])]
num = ['caught', 'units', 'alerts_day', 'precision', 'recall', 'f1', 'pr_auc']
print(main.groupby(['mode', 'model'])[num].median().round(3).to_string())
for p in ('units|', 'FPR|'):
    c = [x for x in t.columns if x.startswith(p)]
    print(main[main.seed == 0].set_index(['mode', 'model'])[c].round(3).T.to_string())
