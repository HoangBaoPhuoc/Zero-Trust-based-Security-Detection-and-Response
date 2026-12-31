#!/usr/bin/env python3
"""One-shot test on campaign v8-20261120 (never analysed before). Frozen 15/12/2026 BEFORE any feature/score of it was computed.
Designed AFTER all other results were known (state this). This campaign is OLDER than the other training data.
Split by time: T_SPLIT = first valid chunk start + 40% of (last valid chunk end - first start). First 2 h = history only.
Train = env2 + H5 + H5b train + windows of 1120 ending <= T_SPLIT. Test = windows of 1120 starting >= T_SPLIT.
An attack unit belongs to the side of its planned start; its windows on the other side are dropped. All attack types kept.
Detector: history rule OR (new object nobody else touched AND RandomForest on A+UOP_noPDP, 2 consecutive windows);
threshold = 99.9th pct of out-of-fold benign (3 folds, 2 h blocks). RF as in pooled_models.py. Seeds 0..4.
CLAIM holds iff in EVERY seed: hybrid catches >= 2 more test units than the rule AND <= 5 false alerts/day.
Reported either way. No change after seeing the result."""
from pathlib import Path
HERE = Path(__file__).resolve().parent
src = (HERE/'pooled_models.py').read_text().split("rows = []\ndef add")[0]
exec(src)
RES = u.REPO/'results/confirm-v8-1120'; RES.mkdir(exist_ok=True)
if (RES/'DONE').exists():
    sys.exit('already scored once')
C = u.REPO/'results/campaign-v8-20261120T0133Z'; shim = RES/'shim'
(shim/'attacks-supp').mkdir(parents=True, exist_ok=True); (shim/'hardbenign').mkdir(exist_ok=True); (shim/'gaps').mkdir(exist_ok=True)
for link, target in ((shim/'bg', C/'bg'), (shim/'bg2', C/'bg2'), (shim/'attacks-supp/adapter', C/'adapter')):
    if not link.exists():
        link.symlink_to(target)
for r in sorted((C/'recovered').iterdir()):
    a = json.loads((r/'export-audit.json').read_text())
    assert a['passed']
    g = shim/'gaps'/r.name; g.mkdir(exist_ok=True)
    for f in r.glob('*.jsonl.gz'):
        if not (g/f.name).exists():
            (g/f.name).symlink_to(f)
    (g/'gap.json').write_text(json.dumps(dict(start=a['start_ns']/1e9, end=a['end_ns']/1e9)))
(shim/'hardbenign/requests.jsonl').touch()
units_ = [dict(x, victim=x['pair_id'].split('->')[1]) for x in json.loads((C/'plan.json').read_text())['attack_units']]
(shim/'attacks-supp/plan.json').write_text(json.dumps(dict(units=units_)))
ch = [json.loads(l) for p in ('bg', 'bg2') for l in open(C/p/'chunks.jsonl')]
ch = [c for c in ch if c['status'] == 'valid']
t0_, t1_ = min(c['t_start'] for c in ch), max(c['t_end'] for c in ch)
split = t0_ + .4 * (t1_ - t0_)
u.uop_windows, u.boundaries = orig_windows, orig_bounds
h.setup(shim, RES/'build', dict(T_EVAL=t0_ + 7200, T_VAL=split, T_TEST=split))
e = u.build(final=True)[0]
e = e[(e.cls != 'context') & (e.t0 >= t0_ + 7200)].copy()
side = np.where(e.t0 >= split, 'test', np.where(e.t0 + u.W <= split, 'train', 'drop'))
ustart = {x['unit_id']: x['start'] for x in units_}
att = (e.y == 1).values
uside = np.array(['test' if ustart.get(n, 0) >= split else 'train' for n in e.unit])
e['part'] = np.where(att & (uside != side), 'drop', side)
e = e[e.part != 'drop'].assign(camp='v1120')
for p in ('train', 'test'):
    s = e[e.part == p]
    print('1120', p, len(s), 'windows', int(s.y.sum()), 'attack windows', s[s.y == 1].unit.nunique(), 'units', flush=True)
d = pd.concat([d, e]).reset_index(drop=True)
X, y = d[cols].values.astype(float), d.y.values
rule = ((d.new_user_object_pair_count > 0) & (d.new_obj_popularity >= 1)).values
gate = (d.new_user_object_pair_count > 0).values & ~rule
start = d.t0.where(d.y == 0, d.groupby(['camp', d.unit.astype(str)]).t0.transform('min'))
grp = pd.factorize(d.camp + '_' + (start // 7200).astype(int).astype(str))[0]
i = np.where(((d.camp.isin(['env2', 'H5'])) | ((d.camp.isin(['H5b', 'v1120'])) & (d.part == 'train'))).values)[0]
j = np.where(((d.camp == 'v1120') & (d.part == 'test')).values)[0]
te = d.iloc[j].reset_index(drop=True)

def persist2(f):
    o = te.sort_values(['user', 'win']).index.values
    s = te.loc[o]
    follows = ((s.user == s.user.shift()) & (s.win - s.win.shift() == 1)).values
    a = f[o]
    out = np.zeros(len(f), bool); out[o] = a & np.r_[False, a[:-1]] & follows
    return out

def score(f):
    r = u.metrics(f.astype(float), te, .5)
    return round(r['unit_recall'] * r['units']), r['units'], r['false_alerts_per_day']

R, G = rule[j], gate[j]
rc = score(R)
rows = [dict(detector='rule', seed=-1, caught=rc[0], units=rc[1], alerts=rc[2])]
for seed in range(5):
    oof = np.zeros(len(i))
    for a, b in GroupKFold(3).split(i, y[i], grp[i]):
        oof[b] = fit_score('RandomForest', i[a], seed)(i[b])
    raw = fit_score('RandomForest', i, seed)(j) > np.quantile(oof[y[i] == 0], .999)
    p = persist2(raw)
    for name, f in (('rule+RF', R | (G & p)), ('RF alone', p)):
        c = score(f)
        rows.append(dict(detector=name, seed=seed, caught=c[0], units=c[1], alerts=c[2]))
t = pd.DataFrame(rows); t.to_csv(RES/'results.csv', index=False)
hy = t[t.detector == 'rule+RF']
ok = bool(((hy.caught - rc[0] >= 2) & (hy.alerts <= 5)).all())
print(t.round(2).to_string(index=False))
print('CLAIM (ML adds to the rule):', ok)
(RES/'DONE').write_text(f'claim={ok}\n')
