#!/usr/bin/env python3
"""Thăm dò, offline: khi KHÔNG có phán quyết, trong một xung đột (>=2 người đọc một đối tượng trong +-W) ai đáng ngờ hơn?
Người dính xung đột trên nhiều đối tượng hơn bị nghi; bằng nhau = chưa phân định. Không phụ thuộc thứ tự đọc.
  python ml/conflict_rank.py <campaign> <tag> <out>"""
import sys
from collections import Counter
from pathlib import Path
import numpy as np, pandas as pd
root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root/'train'), str(root/'ml')]
import h6
campaign, tag, out = Path(sys.argv[1]).resolve(), sys.argv[2], Path(sys.argv[3]).resolve()
assert 'h6' not in campaign.name, 'không mở H6'
got, orig = {}, h6.orig_windows
def capture(df):
    got['req'] = df
    return orig(df)
h6.orig_windows = capture
h6.camp_windows(campaign, tag, h6.plan_start(campaign), out)
req = got['req'].sort_values('ts').reset_index(drop=True)
ts, user, obj = req.ts.values, req.user.values, req.obj.values

rows = []
for minutes in (15, 60, 240):
    W, res = minutes * 60, []
    attack = req[req.lab == 'attack'].drop_duplicates(['unit', 'obj'])
    for a in attack.itertuples():
        lo, hi = np.searchsorted(ts, a.ts - W), np.searchsorted(ts, a.ts + W)
        readers = {}
        for u, o in zip(user[lo:hi], obj[lo:hi]):
            readers.setdefault(o, set()).add(u)
        degree = Counter(u for s in readers.values() if len(s) > 1 for u in s)
        others = readers[a.obj] - {a.user}
        if not others:
            res.append('không có xung đột')
            continue
        rival = max(degree[u] for u in others)
        res.append('chỉ đúng kẻ tấn công' if degree[a.user] > rival else 'đổ cho người khác' if degree[a.user] < rival else 'chưa phân định')
    c = Counter(res)
    rows.append(dict(W_phut=minutes, luot_doc=len(res), **{k: c[k] for k in
                ('chỉ đúng kẻ tấn công', 'chưa phân định', 'đổ cho người khác', 'không có xung đột')}))
print(pd.DataFrame(rows).to_string(index=False))
