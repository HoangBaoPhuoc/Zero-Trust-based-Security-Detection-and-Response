#!/usr/bin/env python3
"""Quy trình ưu tiên chủ sở hữu + xét lại (offline, thăm dò; không dùng mô hình, không đụng H6).
  owner -> không báo | foreign -> báo | unknown -> nghi ngờ nếu luật lịch sử kích hoạt, và giữ lại;
  khi biết chủ của đối tượng -> chấm lại mọi lượt unknown đã giữ: người khác chủ -> báo muộn, chính chủ -> gỡ nghi ngờ.
  Giả định: một đối tượng một chủ, không chia sẻ.
  python ml/ownership_first.py test
  python ml/ownership_first.py run <campaign> <tag> <out>"""
import sys
from collections import defaultdict
from pathlib import Path
import numpy as np, pandas as pd


def detect(reqs):
    """reqs: (user, obj, verdict) theo thời gian. -> list trạng thái cuối 'alert' | 'suspect' | 'ok' và cờ báo muộn."""
    owner, pending, seen_pair, readers = {}, defaultdict(list), set(), defaultdict(set)
    state, late = ['ok'] * len(reqs), [False] * len(reqs)
    for i, (user, obj, verdict) in enumerate(reqs):
        hist = (user, obj) not in seen_pair and bool(readers[obj] - {user})
        seen_pair.add((user, obj)); readers[obj].add(user)
        if verdict == 'owner' and obj not in owner:
            owner[obj] = user
            for j in pending.pop(obj, []):
                if reqs[j][0] == user:
                    state[j] = 'ok'
                else:
                    state[j], late[j] = 'alert', True
        if verdict == 'owner':
            continue
        if verdict == 'foreign':
            state[i] = 'alert'
        elif obj in owner:                                   # PDP không trả lời nhưng log đã cho biết chủ
            state[i] = 'ok' if owner[obj] == user else 'alert'
        else:
            state[i] = 'suspect' if hist else 'ok'
            pending[obj].append(i)
    return state, late


def test():
    U = 'unknown'
    s, late = detect([('ke_la', 'o', U), ('chu', 'o', 'owner')])
    assert s == ['alert', 'ok'] and late[0], 'kẻ đọc trước, chủ đọc sau'
    s, late = detect([('chu', 'o', U), ('ke_la', 'o', U), ('chu', 'o', 'owner')])
    assert s == ['ok', 'alert', 'ok'], 'nghi ngờ rồi xác nhận'
    s, _ = detect([('a', 'o', U), ('chu', 'o', U)])
    assert s == ['ok', 'suspect'], 'không bao giờ biết chủ: chủ vẫn bị nghi (hạn chế)'
    s, _ = detect([('chu', 'o', 'owner'), ('ke_la', 'o', 'foreign'), ('ke_la', 'o', 'foreign')])
    assert s == ['ok', 'alert', 'alert'], 'đọc lặp lại vẫn báo'
    print('4/4 ca logic đúng')


def run(campaign, tag, out):
    root = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(root/'train'), str(root/'ml')]
    import h6
    got, orig = {}, h6.orig_windows
    def capture(df):
        got['req'] = df
        return orig(df)
    h6.orig_windows = capture
    campaign = Path(campaign).resolve()
    h6.camp_windows(campaign, tag, h6.plan_start(campaign), Path(out).resolve())
    req = got['req'].sort_values('ts').reset_index(drop=True)
    attack = (req.lab == 'attack').values
    units = req.unit.where(req.lab == 'attack')
    rows = []
    for p in (0, .25, .5, .75, 1):
        for seed in range(5 if 0 < p < 1 else 1):
            hide = np.random.default_rng(seed).random(len(req)) < p          # mất phán quyết theo từng REQUEST
            v = np.where(hide, 'unknown', req.verdict.fillna('unknown'))
            state, late = detect(list(zip(req.user, req.obj, v)))
            state, late = np.array(state), np.array(late)
            benign = req.lab.isna().values
            rows.append(dict(p=p, units=units.nunique(),
                             caught_alert=units[state == 'alert'].nunique(),
                             caught_alert_or_suspect=units[state != 'ok'].nunique(),
                             attack_late_only=units[late].nunique(),
                             benign_alert=int(((state == 'alert') & benign).sum()),
                             benign_suspect=int(((state == 'suspect') & benign).sum()),
                             benign_reads=int(benign.sum())))
    print(pd.DataFrame(rows).groupby('p').mean().round(1).to_string())


if __name__ == '__main__':
    test() if sys.argv[1] == 'test' else run(*sys.argv[2:5])
