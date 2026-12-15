#!/usr/bin/env python3
"""SECONDARY / EXPLORATORY, written 15/12/2026 while the frozen RF run (confirm_v8_1120.py) was still unread.
(A) same time split and rules as the frozen test, all 10 models, 5 seeds, k=2 (k=1,3 also listed).
(B) new pooled dataset env2 + H5 + H5b + v1120, grouped 5-fold CV (2 h blocks per campaign), 10 models, k=2, seed 0.
The confirmatory claim stays the frozen RF one. The best of 10 models is not a confirmed result."""
from pathlib import Path
HERE = Path(__file__).resolve().parent
src = (HERE/'confirm_v8_1120.py').read_text().split("def persist2(f):")[0]
src = src.replace("    sys.exit('already scored once')", "    pass")
exec(src)
OUT2 = u.REPO/'results/v1120-models'; OUT2.mkdir(exist_ok=True)

def persist(f, t, k):
    o = t.sort_values(['user', 'win']).index.values
    s_ = t.loc[o]
    follows = ((s_.user == s_.user.shift()) & (s_.win - s_.win.shift() == 1)).values
    a = f[o]; run = a.copy(); chain = np.ones(len(a), bool)
    for n in range(1, k):
        chain &= np.r_[np.zeros(n - 1, bool), follows[:len(a) - n + 1]]
        run &= np.r_[np.zeros(n, bool), a[:-n]] & chain
    out = np.zeros(len(f), bool); out[o] = run
    return out

def add(rows, part, model, k, seed, f, t):
    r = u.metrics(f.astype(float), t, .5)
    rows.append(dict(pr_auc=np.nan if model == 'rule' or part.startswith('B') else AP[0], part=part, model=model, k=k, seed=seed, caught=round(r['unit_recall'] * r['units']), units=r['units'], alerts=r['false_alerts_per_day']))

def flags(name, seed, i, j):
    oof = np.zeros(len(i))
    for a, b in GroupKFold(3).split(i, y[i], grp[i]):
        oof[b] = fit_score(name, i[a], seed)(i[b])
    sc_ = fit_score(name, i, seed)(j)
    AP[0] = average_precision_score(y[j], sc_)        # window-level PR-AUC of the model alone
    return sc_ > np.quantile(oof[y[i] == 0], .999)

from sklearn.metrics import average_precision_score
AP = [np.nan]
rows = []
add(rows, 'A time split', 'rule', 0, 0, rule[j], te)
for seed in range(5):
    for name in MODELS:
        raw = flags(name, seed, i, j)
        for k in (1, 2, 3):
            add(rows, 'A time split', name, k, seed, rule[j] | (gate[j] & persist(raw, te, k)), te)
            add(rows, 'A time split', name + ' (alone)', k, seed, persist(raw, te, k), te)
        print('A done', name, seed, flush=True)
    pd.DataFrame(rows).to_csv(OUT2/'results.csv', index=False)

camps = ('env2', 'H5', 'H5b', 'v1120')
full = {}
for name in MODELS:
    f = np.zeros(len(d), bool)
    for a, b in StratifiedGroupKFold(5, shuffle=True, random_state=0).split(X, y, grp):
        f[b] = flags(name, 0, a, b)
    full[name] = f
    for c in camps:
        m = np.where(d.camp == c)[0]
        t = d.iloc[m].reset_index(drop=True)
        add(rows, 'B pooled ' + c, name, 2, 0, rule[m] | (gate[m] & persist(f[m], t, 2)), t)
        add(rows, 'B pooled ' + c, name + ' (alone)', 2, 0, persist(f[m], t, 2), t)
    pd.DataFrame(rows).to_csv(OUT2/'results.csv', index=False)
    print('B done', name, flush=True)
for c in camps:
    m = np.where(d.camp == c)[0]
    add(rows, 'B pooled ' + c, 'rule', 0, 0, rule[m], d.iloc[m].reset_index(drop=True))
t = pd.DataFrame(rows); t.to_csv(OUT2/'results.csv', index=False)
print(t.groupby(['part', 'model', 'k']).agg(caught_min=('caught', 'min'), caught_max=('caught', 'max'), units=('units', 'first'),
      alerts_max=('alerts', 'max'), pr_auc=('pr_auc', 'mean')).round(3).to_string())
