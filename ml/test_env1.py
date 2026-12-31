#!/usr/bin/env python3
"""EXPLORATORY, POST-HOC (15/12/2026): same training as split B of time_ordered_all.py, tested on env1
(another lab build, collected BEFORE env2, no hard-benign scenarios: an easier cross-environment check, not a time test).
  A: train env2                      -> test H5 (all parts)
  B: train env2 + H5 + H5b train     -> test H5b test
rule+ML, threshold 99.9th pct of out-of-fold benign, ML must fire on k consecutive windows. All settings reported."""
from pathlib import Path
src = (Path(__file__).resolve().parent/'pooled_models.py').read_text().split("rows = []\ndef add")[0]
exec(src)
NAMES = list(MODELS)   # all 10: each one's contribution on top of the rule
import subprocess, time
u.uop_windows, u.boundaries = orig_windows, orig_bounds
# env1 predates the supplementary layout: build a read-only shim (symlinks to the raw data + a unit plan)
src_, shim_ = u.REPO/'results/campaign-v8-20261124T1132Z', OUT/'env1-shim'
(shim_/'attacks-supp').mkdir(parents=True, exist_ok=True); (shim_/'hardbenign').mkdir(exist_ok=True)
for link, target in ((shim_/'bg', src_/'bg'), (shim_/'bg2', src_/'bg2'), (shim_/'attacks-supp/adapter', src_/'adapter')):
    if not link.exists():
        link.symlink_to(target)
(shim_/'hardbenign/requests.jsonl').touch()
units_ = [dict(x, victim=x['pair_id'].split('->')[1]) for x in json.loads((src_/'plan.json').read_text())['attack_units']]
(shim_/'attacks-supp/plan.json').write_text(json.dumps(dict(units=units_)))
h.setup(shim_, OUT/'env1', dict(T_EVAL=0, T_VAL=4e9, T_TEST=4e9))
e = u.build(final=True)[0]
e = e[e.part.isin(['train', 'val', 'test'])].assign(camp='env1')
print('env1', len(e), 'windows,', int(e.y.sum()), 'attack,', e[e.y == 1].unit.nunique(), 'units', flush=True)
d = pd.concat([d, e]).reset_index(drop=True)
X, y = d[cols].values.astype(float), d.y.values
rule = ((d.new_user_object_pair_count > 0) & (d.new_obj_popularity >= 1)).values
gate = (d.new_user_object_pair_count > 0).values & ~rule
start = d.t0.where(d.y == 0, d.groupby(['camp', d.unit.astype(str)]).t0.transform('min'))
grp = pd.factorize(d.camp + '_' + (start // 7200).astype(int).astype(str))[0]
while subprocess.run(['tmux', 'has-session', '-t', 'timeall'], capture_output=True).returncode == 0:
    time.sleep(30)
SPLITS = {'all->env1': (d.camp.isin(['env2', 'H5']) | ((d.camp == 'H5b') & (d.part == 'train')), d.camp == 'env1')}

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
            pd.DataFrame(rows).to_csv(OUT/'test_env1.csv', index=False)
            print('done', split, name, seed, flush=True)
t = pd.DataFrame(rows)
print(t.groupby(['split', 'model', 'k']).agg(caught_min=('caught', 'min'), caught_max=('caught', 'max'), units=('units', 'first'),
      alerts_med=('alerts', 'median'), alerts_max=('alerts', 'max')).round(2).to_string())
