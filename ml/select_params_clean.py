#!/usr/bin/env python3
"""Chọn siêu tham số XGBoost SẠCH: không dùng biến thể `holdout:*` ở bất kỳ bước chọn nào.

Lý do (10/11/2026): `select_params.py` chọn theo recall trên dương `holdout:*` của VALIDATION, tức dùng chính các
biến thể slow-drip dành cho test (đề cương Bước 3: "biến thể thủ công riêng cho tập test") để chọn mô hình, nên số
recall trên biến thể chưa thấy có thể lạc quan. Bản này khai báo trước:
  - Phạm vi `same-user` (phạm vi chính).
  - Train: bỏ dương `holdout:*` (như phép kiểm biến thể chưa thấy).
  - Validation: BỎ dương `holdout:*`; chỉ dùng âm và dương burst (`train:*`).
  - Chỉ số: PR-AUC trên validation, trung bình qua mốc rolling-origin và seed. Lưới nhỏ cố định như bản cũ.
  python3 ml/select_params_clean.py --features "results/final/features_v2/*.csv.gz" --out results/final/param_select_clean
"""
import argparse, itertools, json, os, sys
import numpy as np
from sklearn.metrics import average_precision_score
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev
from cv_ablation import folds

GRID = {"max_depth": [2, 3, 4], "min_child_weight": [1, 5, 10]}
FIXED = dict(n_estimators=300, learning_rate=0.05, subsample=0.8, colsample_bytree=0.6)

ap = argparse.ArgumentParser()
ap.add_argument("--features", required=True); ap.add_argument("--out", required=True)
ap.add_argument("--seeds", type=int, default=2)
ap.add_argument("--scope", default="same-user")
a = ap.parse_args()
df, _ = ev.load(a.features)
d = ev.prepare(df, "bola", a.scope, 0.0)
cols = ev.V2_A + ev.V2_B
chunks = sorted(d["chunk"].unique())
res = []
for md, mcw in itertools.product(GRID["max_depth"], GRID["min_child_weight"]):
    ev.XGB_PARAMS.clear(); ev.XGB_PARAMS.update(FIXED, max_depth=md, min_child_weight=mcw)
    sc = []
    for f in folds(chunks):
        tr = d[d["chunk"].isin(f["train"])]; va = d[d["chunk"].isin(f["val"])]
        hold = lambda x: x["variant_group"].str.startswith("holdout:")
        tr = tr[~((tr["y"] == 1) & hold(tr))]
        vc = va[~((va["y"] == 1) & hold(va))]          # validation SẠCH: không có biến thể test
        if tr["y"].sum() < 3 or vc["y"].sum() < 3:
            continue
        for seed in range(a.seeds):
            m = ev.fit(tr[cols], tr["y"].values, seed=seed)
            sc.append(average_precision_score(vc["y"].values, m.predict_proba(vc[cols])[:, 1]))
    res.append({"max_depth": md, "min_child_weight": mcw, "val_clean_prauc": float(np.mean(sc)), "n": len(sc)})
    print(res[-1], flush=True)
best = max(res, key=lambda r: r["val_clean_prauc"])
chosen = dict(FIXED, max_depth=best["max_depth"], min_child_weight=best["min_child_weight"])
os.makedirs(a.out, exist_ok=True)
json.dump(res, open(os.path.join(a.out, "grid.json"), "w"), indent=1)
json.dump(chosen, open(os.path.join(a.out, "chosen.json"), "w"), indent=1)
print("CHỌN:", chosen)
