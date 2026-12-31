#!/usr/bin/env python3
"""ML cho nhánh unknown (khai báo: docs/KHAI-BAO-NHANH-UNKNOWN-2026-12-18.md).
  python ml/unknown_branch.py old <out>     # H5b, XGBoost train lại KHÔNG có H5b (thăm dò)
  python ml/unknown_branch.py score <out>   # H6, mô hình đóng băng, chỉ sau train/h6.py score, một lần"""
import json, sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.model_selection import GroupKFold
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'train'), str(ROOT/'ml')]
import h6, train as T
from ownership_first import detect

mode, out = sys.argv[1], Path(sys.argv[2]).resolve()
RES = ROOT/'train/h6/results'
assert json.loads((ROOT/'train/h6/FROZEN.sha256').read_text()) == h6.sha(h6.sha_files()), 'file đóng băng đã đổi'
frozen = joblib.load(ROOT/'train/h6/models/XGBoost-rule_ML.joblib')
if mode == 'old':
    campaign, tag = ROOT/'results/campaign-h5b-20261213T0827Z', 'H5b'
else:
    assert mode == 'score'
    if not (RES/'test.csv').exists():
        sys.exit('H6 chưa chấm: không mở dữ liệu test')
    if (RES/'unknown_branch.csv').exists():
        sys.exit('đã chấm rồi')
    campaign, tag = ROOT/'results/campaign-h6-20261216T1506Z', 'H6'

got, orig = {}, h6.orig_windows
def capture(df):
    got['req'] = df
    return orig(df)
h6.orig_windows = capture
s0 = h6.plan_start(campaign)
wd, first = h6.camp_windows(campaign, tag, s0, out/'build')
if mode == 'score':
    wd = wd[first >= s0 + 14 * 3600]
wd = wd.reset_index(drop=True)
req = got['req'].sort_values('ts').reset_index(drop=True)
part = h6.Part(wd)
feats = frozen['features']

if mode == 'old':       # H5b nằm trong dữ liệu train của mô hình đóng băng -> train lại không có H5b, cùng tham số
    d, _ = T.load()
    tr = d[d.camp != 'H5b'].reset_index(drop=True)
    X, y = tr[feats].values.astype(float), tr.y.values
    params = dict(frozen['params']); wpow = params.pop('wpow')
    make = lambda i: T.XGBClassifier(subsample=.8, colsample_bytree=.8, n_jobs=4, random_state=T.SEED,
                                     scale_pos_weight=((y[i] == 0).sum() / y[i].sum()) ** wpow, **params).fit(X[i], y[i])
    oof = np.zeros(len(tr))
    for i, j in GroupKFold(5).split(X, y, tr.block):
        oof[j] = make(i).predict_proba(X[j])[:, 1]
    model, thr = make(np.arange(len(tr))), float(np.quantile(oof[y == 0], .999))   # ngưỡng cố định: 99,9
else:
    model, thr = frozen['model'], frozen['threshold']
both = part.apply(T.scores(model, wd[feats].values.astype(float)) > thr, frozen['k'], 'rule+ML')
ml_extra = both & ~part.rule
if mode == 'score':
    t = pd.read_csv(RES/'test.csv').set_index(['model', 'mode']).loc[('XGBoost', 'rule+ML')]
    j = part.judge(both)
    assert j['caught'] == t.caught and abs(j['alerts_day'] - t.alerts_day) < 1e-6, 'không tái lập được H6'

idx = []                                                  # chỉ số request của từng cửa sổ
by_user = {n: (g.ts.values, g.index.values) for n, g in req.groupby('user')}
for r in wd.itertuples():
    ts, i = by_user[r.user]
    end = r.win * h6.u.STEP
    idx.append(i[np.searchsorted(ts, end - h6.u.W):np.searchsorted(ts, end)])
new, pop, objs = req.pair_new.values.astype(bool), req.popularity.values, sorted(req.obj.unique())
truth = req.verdict.fillna('unknown').values

rows = []
for unit_of_mask in ('request', 'object'):
    for p in (0, .25, .5, .75, 1):
        for seed in range(5 if 0 < p < 1 else 1):
            rng = np.random.default_rng(seed)
            if unit_of_mask == 'request':
                hide = rng.random(len(req)) < p
            else:
                hide = req.obj.isin(set(rng.choice(objs, int(round(p * len(objs))), replace=False))).values
            v = np.where(hide, 'unknown', truth)
            state, late = detect(list(zip(req.user, req.obj, v)))
            state, late = np.array(state), np.array(late)
            unk = v == 'unknown'
            foreign = np.array([(v[i] == 'foreign').any() for i in idx])
            hist = np.array([(new[i] & (pop[i] >= 1) & unk[i]).any() for i in idx])
            open_new = np.array([(new[i] & unk[i]).any() for i in idx])
            back = np.array([late[i].any() for i in idx])          # xét lại khi biết chủ (báo muộn)
            rules = foreign | (part.rule & hist)
            ml = ml_extra & open_new
            for name, flag in (('1 luat', rules), ('2 luat+ML', rules | ml),
                               ('3 luat+xet lai', rules | back), ('4 luat+ML+xet lai', rules | ml | back)):
                j = part.judge(flag)
                rows.append(dict(mask=unit_of_mask, p=p, seed=seed, config=name, caught=j['caught'], units=j['units'],
                                 alerts_day=j['alerts_day'], fp_windows=int((flag & (wd.y == 0)).sum())))
raw = pd.DataFrame(rows)
if mode == 'score':
    raw.to_csv(RES/'unknown_branch.csv', index=False)
print(raw.drop(columns='seed').groupby(['mask', 'p', 'config'], sort=False).mean().round(2).to_string())
