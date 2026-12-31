#!/usr/bin/env python3
"""Sửa báo nhầm owner của luật lịch sử: bỏ cảnh báo khi MỌI đối tượng đáng ngờ trong cửa sổ có phán quyết PDP `owner`.
`unknown` và `foreign` vẫn cảnh báo như cũ. Chỉ luật, không mô hình. Không sửa file đã đóng băng.
  python ml/owner_fix.py <campaign dir> <tag> <out dir>
Mức thiếu phán quyết p: che MỌI phán quyết của một phần p đối tượng (5 lần ngẫu nhiên)."""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'train')); sys.path.insert(0, str(ROOT/'ml'))
import h6, train as T

campaign, tag, out = Path(sys.argv[1]).resolve(), sys.argv[2], Path(sys.argv[3])
if 'h6' in campaign.name and not (ROOT/'train/h6/results/test.csv').exists():
    sys.exit('H6 chưa chấm: không mở dữ liệu test')

got, orig = {}, h6.orig_windows
def capture(df):
    got['req'] = df
    return orig(df)
h6.orig_windows = capture
wd, _ = h6.camp_windows(campaign, tag, h6.plan_start(campaign), out)
wd = wd.reset_index(drop=True)
req = got['req']

sus = req[req.pair_new & (req.popularity >= 1)]                     # request làm luật lịch sử kích hoạt
per_user = {n: (g.ts.values, g.obj.values, g.verdict.values) for n, g in sus.sort_values('ts').groupby('user')}
inside = []
for r in wd.itertuples():
    ts, obj, v = per_user.get(r.user, (np.array([]), [], []))
    end = r.win * h6.u.STEP
    s = slice(np.searchsorted(ts, end - h6.u.W), np.searchsorted(ts, end))
    inside.append((obj[s], v[s]))

part = h6.Part(wd)
assert (part.rule == np.array([len(o) > 0 for o, _ in inside])).all(), 'không khớp luật gốc'
objs = sorted(req.obj.unique())
rows = []
for p in (0, .25, .5, .75, 1):
    for seed in range(5 if 0 < p < 1 else 1):
        hidden = set(np.random.default_rng(seed).choice(objs, int(round(p * len(objs))), replace=False))
        keep = np.array([any(x != 'owner' or o in hidden for o, x in zip(*w)) for w in inside], bool)
        for name, flag in (('luat', part.rule), ('luat+owner', part.rule & keep)):
            j = part.judge(flag)
            rows.append(dict(p=p, rule=name, caught=j['caught'], units=j['units'], alerts_day=j['alerts_day'],
                             fp_windows=int((flag & (wd.y == 0)).sum())))
t = pd.DataFrame(rows).groupby(['p', 'rule'], sort=False).mean().round(2)
owner_only = np.array([len(o) > 0 and all(x == 'owner' for x in v) for o, v in inside])
print(t.to_string())
print('cửa sổ luật báo:', int(part.rule.sum()), '| báo nhầm:', int((part.rule & (wd.y == 0)).sum()),
      '| người đọc là owner:', int(owner_only.sum()), '(trong đó gắn nhãn tấn công:', int((owner_only & (wd.y == 1)).sum()), ')')
print('phán quyết trên request làm luật kích hoạt:', sus.verdict.fillna('none').value_counts().to_dict())
