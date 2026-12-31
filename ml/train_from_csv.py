"""Train và test từ một file duy nhất: ml-dataset/kltn-dataset.csv (không cần results/, không cần log thô).

  python ml/train_from_csv.py cv   --model xgb    # 5-fold trên 7 đợt thu (split=train)
  python ml/train_from_csv.py test --model xgb    # train trên toàn bộ split=train, chấm trên đợt B2 (split=test)

Thêm mô hình khác: thêm một dòng vào MODELS. Mỗi dòng nhận y, trả về mô hình có fit và predict_proba.
Ngưỡng và k (số cửa sổ liên tiếp) chỉ chọn trên phần train, với ngân sách --budget báo động giả/ngày.
"""
import argparse
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

META = ['split', 'camp', 'cv_fold', 'block', 'user', 't0', 'win', 'unit', 'cls', 'y']   # không được dùng làm đặc trưng
COOLDOWN, WINDOW = 900, 300                                                          # giây
MODELS = {
    'xgb': lambda y: XGBClassifier(max_depth=4, n_estimators=400, learning_rate=.05, subsample=.8, colsample_bytree=.8, n_jobs=4,
                                   random_state=0, scale_pos_weight=((y == 0).sum()/max(1, y.sum()))**.5),
    'histgb': lambda y: HistGradientBoostingClassifier(random_state=0, class_weight='balanced'),
    'rf': lambda y: RandomForestClassifier(300, min_samples_leaf=3, class_weight='balanced_subsample', n_jobs=4, random_state=0),
    'et': lambda y: ExtraTreesClassifier(300, min_samples_leaf=3, class_weight='balanced_subsample', n_jobs=4, random_state=0),
    'logreg': lambda y: make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight='balanced')),
}


def days_covered(d):
    """Số ngày thật sự có cửa sổ, tính riêng từng đợt thu."""
    return sum(WINDOW + np.minimum(np.diff(np.sort(g.values)), WINDOW).sum() for _, g in d.groupby('camp').t0)/86400


def alarm(d, over, k):
    """k=2: chỉ báo động khi hai cửa sổ liền nhau của cùng một người dùng đều vượt ngưỡng."""
    if k == 1: return over
    s = d.assign(over=over).sort_values(['camp', 'user', 'win'])
    follows = (s.camp == s.camp.shift()) & (s.user == s.user.shift()) & (s.win.diff() == 1)
    return (s.over & s.over.shift(fill_value=False) & follows).reindex(d.index).values


def judge(d, flag):
    """Ca tấn công bị bắt nếu có ít nhất một cửa sổ báo động. Báo động giả của một người trong 15 phút chỉ tính một lần."""
    false_alarms = 0
    for _, t in d[(d.y == 0) & flag].sort_values('t0').groupby(['camp', 'user']).t0:
        last = -np.inf
        for x in t:
            if x - last >= COOLDOWN: false_alarms, last = false_alarms + 1, x
    return d.unit[(d.y == 1) & flag].nunique(), d.unit[d.y == 1].nunique(), false_alarms


def fit_and_flag(name, train, test, F, budget):
    fit = lambda d: MODELS[name](d.y.values).fit(d[F].values.astype(float), d.y.values)
    score = lambda m, d: m.predict_proba(d[F].values.astype(float))[:, 1]
    oof, days, best = np.zeros(len(train)), days_covered(train), None
    for a, b in GroupKFold(4).split(train, train.y, train.block): oof[b] = score(fit(train.iloc[a]), train.iloc[b])
    for q in (.99, .995, .998, .999, .9995, .9998, .9999, .99995):
        thr = float(np.quantile(oof[train.y.values == 0], q))
        for k in (1, 2):
            caught, _, fa = judge(train, alarm(train, oof > thr, k))
            key = (fa/days <= budget, caught, -fa/days)
            if best is None or key > best[0]: best = (key, thr, k)
    _, thr, k = best
    return alarm(test, score(fit(train), test) > thr, k), thr, k


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('mode', choices=['cv', 'test']); p.add_argument('--model', choices=MODELS, default='xgb')
    p.add_argument('--budget', type=float, default=2.0)
    p.add_argument('--csv', type=Path, default=Path(__file__).resolve().parents[1]/'ml-dataset/kltn-dataset.csv')
    a = p.parse_args(); D = pd.read_csv(a.csv); F = [c for c in D.columns if c not in META]
    train = D[D.split == 'train'].reset_index(drop=True)
    if a.mode == 'test': jobs = [('B2', train, D[D.split == 'test'].reset_index(drop=True))]
    else:
        jobs, num = [], train.block.str.rsplit('_', n=1).str[1].astype(int)
        for i in range(5):
            held = train.cv_fold == i; near = {(c, n + s) for c, n in set(zip(train.camp[held], num[held])) for s in (-1, 1)}
            purge = pd.Series(list(zip(train.camp, num))).isin(near)            # bỏ khối 2 giờ sát phần chấm
            jobs.append((f'fold {i}', train[~held & ~purge].reset_index(drop=True), train[held].reset_index(drop=True)))
    total = np.zeros(3); total_days = 0
    for label, tr, te in jobs:
        flag, thr, k = fit_and_flag(a.model, tr, te, F, a.budget); days = days_covered(te); r = judge(te, flag)
        total += r; total_days += days
        print(f'{label}: bắt {r[0]}/{r[1]}, báo động giả {r[2]/days:.2f}/ngày (ngưỡng {thr:.4f}, k={k})', flush=True)
    print(f'TỔNG {a.model}: bắt {total[0]:.0f}/{total[1]:.0f}, báo động giả {total[2]/total_days:.2f}/ngày')


if __name__ == '__main__': main()
