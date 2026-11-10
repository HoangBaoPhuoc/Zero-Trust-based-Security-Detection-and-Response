#!/usr/bin/env python3
"""Chọn siêu tham số XGBoost CHỈ bằng validation (không đọc test).

Tiêu chí (khai báo trước khi chạy): với mỗi mốc rolling-origin, huấn luyện trên train đã bỏ dương
`holdout:*` (đúng như phép kiểm biến thể chưa thấy), rồi đo recall tại FPR 1% (oracle) trên dương
`holdout:*` CỦA VALIDATION. Lấy trung bình qua mốc và seed, phạm vi `all`. Lưới nhỏ, cố định.
  python3 ml/select_params.py --features "results/final/features_v2/*.csv.gz" --out results/final/param_select
"""
import argparse, itertools, json, os, sys
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev
from cv_ablation import folds

GRID = {"max_depth": [2, 3, 4], "min_child_weight": [1, 5, 10]}
FIXED = dict(n_estimators=300, learning_rate=0.05, subsample=0.8, colsample_bytree=0.6)

ap = argparse.ArgumentParser()
ap.add_argument("--features", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--seeds", type=int, default=2)
a = ap.parse_args()
df, _ = ev.load(a.features)
d = ev.prepare(df, "bola", "all", 0.0)
cols = ev.V2_A + ev.V2_B
chunks = sorted(d["chunk"].unique())
res = []
for md, mcw in itertools.product(GRID["max_depth"], GRID["min_child_weight"]):
    ev.XGB_PARAMS.clear(); ev.XGB_PARAMS.update(FIXED, max_depth=md, min_child_weight=mcw)
    rec = []
    for f in folds(chunks):
        tr = d[d["chunk"].isin(f["train"])]; va = d[d["chunk"].isin(f["val"])]
        tr = tr[~((tr["y"] == 1) & tr["variant_group"].str.startswith("holdout:"))]
        vu = va[(va["y"] == 0) | va["variant_group"].str.startswith("holdout:")]
        if tr["y"].sum() < 3 or vu["y"].sum() < 3:
            continue
        for seed in range(a.seeds):
            m = ev.fit(tr[cols], tr["y"].values, seed=seed)
            rec.append(ev.recall_at_fpr(vu["y"].values, m.predict_proba(vu[cols])[:, 1], 0.01))
    res.append({"max_depth": md, "min_child_weight": mcw, "val_unseen_recall": float(np.mean(rec)), "n": len(rec)})
    print(res[-1], flush=True)
best = max(res, key=lambda r: r["val_unseen_recall"])
chosen = dict(FIXED, max_depth=best["max_depth"], min_child_weight=best["min_child_weight"])
os.makedirs(a.out, exist_ok=True)
json.dump(res, open(os.path.join(a.out, "grid.json"), "w"), indent=1)
json.dump(chosen, open(os.path.join(a.out, "chosen.json"), "w"), indent=1)
print("CHỌN:", chosen)
