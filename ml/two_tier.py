#!/usr/bin/env python3
"""Phân tích phụ hai tầng trên H6 (khai báo: docs/KHAI-BAO-HAI-TANG-2026-12-18.md). Không train, không chỉnh ngưỡng.
  python ml/two_tier.py check <out>   # thử đường chạy trên H5b (ML là in-sample, KHÔNG dùng số)
  python ml/two_tier.py score <out>   # H6, chỉ sau khi train/h6.py score đã chạy; một lần"""
import json, sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'train')); sys.path.insert(0, str(ROOT/'ml'))
import h6, train as T

mode, out = sys.argv[1], Path(sys.argv[2]).resolve()
RES = ROOT/'train/h6/results'
frozen = json.loads((ROOT/'train/h6/FROZEN.sha256').read_text())
assert frozen == h6.sha(h6.sha_files()), 'file đóng băng đã đổi'
if mode == 'check':
    campaign, tag = ROOT/'results/campaign-h5b-20261213T0827Z', 'H5b'
else:
    assert mode == 'score'
    if not (RES/'test.csv').exists():
        sys.exit('H6 chưa chấm: không mở dữ liệu test')
    if (RES/'two_tier.csv').exists():
        sys.exit('đã chấm rồi')
    found = sorted(ROOT.glob('results/campaign-h6-20261216T1506Z'))
    campaign, tag = found[0], 'H6'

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
req = got['req']

# các request (đối tượng, phán quyết, có làm luật lịch sử kích hoạt không) trong từng cửa sổ
per_user = {n: (g.ts.values, g.obj.values, g.verdict.values, g.pair_new.values.astype(bool), g.popularity.values)
            for n, g in req.sort_values('ts').groupby('user')}
inside = []
for r in wd.itertuples():
    ts, obj, v, new, pop = per_user[r.user]
    end = r.win * h6.u.STEP
    k = slice(np.searchsorted(ts, end - h6.u.W), np.searchsorted(ts, end))
    inside.append((obj[k], v[k], new[k], pop[k]))

part = h6.Part(wd)
a = joblib.load(ROOT/'train/h6/models/XGBoost-rule_ML.joblib')
ml_raw = T.scores(a['model'], wd[a['features']].values.astype(float)) > a['threshold']
both = part.apply(ml_raw, a['k'], a['mode'])                      # đúng như H6: luật lịch sử | ML
assert (part.rule == np.array([(n & (p >= 1)).any() for _, _, n, p in inside])).all(), 'không khớp luật lịch sử'
ml_extra = both & ~part.rule
if mode == 'score':                                               # mức che 100% phải tái lập đúng kết quả chính
    t = pd.read_csv(RES/'test.csv').set_index(['model', 'mode']).loc[('XGBoost', 'rule+ML')]
    j = part.judge(both)
    assert j['caught'] == t.caught and abs(j['alerts_day'] - t.alerts_day) < 1e-6, 'không tái lập được H6'

objs = sorted(req.obj.unique())
rows = []
for p in (0, .25, .5, .75, 1):
    for seed in range(5 if 0 < p < 1 else 1):
        hidden = set(np.random.default_rng(seed).choice(objs, int(round(p * len(objs))), replace=False))
        see = [np.array([x if o not in hidden else 'unknown' for o, x in zip(w[0], w[1])], dtype=object) for w in inside]
        foreign = np.array([(v == 'foreign').any() for v in see], bool)
        hist_keep = np.array([(v[w[2] & (w[3] >= 1)] != 'owner').any() for v, w in zip(see, inside)], bool)
        ml_keep = np.array([(v[w[2]] != 'owner').any() for v, w in zip(see, inside)], bool)
        veto = (part.rule & hist_keep) | (ml_extra & ml_keep)
        for name, flag in (('A tang1: foreign', foreign), ('B luat lich su', part.rule), ('C luat+XGB (H6)', both),
                           ('D foreign+luat', foreign | part.rule), ('E foreign+luat+XGB', foreign | both),
                           ('F E co bo owner', foreign | veto)):
            j = part.judge(flag)
            rows.append(dict(p=p, seed=seed, config=name, caught=j['caught'], units=j['units'], alerts_day=j['alerts_day'],
                             fp_windows=int((flag & (wd.y == 0)).sum())))
raw = pd.DataFrame(rows)
t = raw.drop(columns='seed').groupby(['p', 'config'], sort=False).mean().round(2)
if mode == 'score':
    raw.to_csv(RES/'two_tier.csv', index=False)
    print(t.to_string())
    y = wd.y.values == 1
    print('phán quyết thật trên request đối tượng của cửa sổ test:',
          pd.Series(np.concatenate([w[1] for w in inside])).fillna('none').value_counts().to_dict())
else:
    print('CHẠY THỬ, số của ML là in-sample nên không dùng\n' + t.to_string())
