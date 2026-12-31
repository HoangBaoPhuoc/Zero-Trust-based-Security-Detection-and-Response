#!/usr/bin/env python3
"""Giai đoạn C — phân tích recall theo TỪNG biến thể chưa thấy (đề cương mục 7: ≥ 0,70).

Quy trình y hệt `unseen_variant` của evaluate.py: bỏ dương `holdout:*` khỏi train,
ngưỡng FPR 1% chọn trên validation, đo recall trên dương `holdout:*` của test.
Khác ở chỗ: (1) tách theo từng biến thể, (2) lặp qua nhiều mốc rolling-origin
(test của các mốc rời nhau nên gộp được), (3) so A với A+B, (4) báo thêm
recall theo lượt và số request của lượt trong cửa sổ để thấy vì sao khó.

Chẩn đoán phụ `--diag-no-obj` (KHÔNG thay kết quả chính): bỏ n_obj/n_obj_new/
frac_obj_new để xem mô hình có dựa quá nhiều vào mã đối tượng không.

  python3 ml/variant_analysis.py --features "results/final/features_v2/*.csv.gz" \
          --out results/final/variant_analysis
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from cv_ablation import folds  # noqa: E402

OBJ = ["n_obj", "n_obj_new", "frac_obj_new"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--scopes", default="all,user,same-user")
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--diag-no-obj", action="store_true")
    ap.add_argument("--seen", default="", help="các biến thể holdout:* (phân tách bằng dấu phẩy) cho vào train; "
                    "chúng bị loại khỏi test. Mặc định rỗng = giao thức gốc (train chỉ burst).")
    a = ap.parse_args()
    seen = [x for x in a.seen.split(",") if x]
    df, fmt = ev.load(a.features)
    A, B = ev.V2_A, ev.V2_B
    cfgs = {"A": A, "A+B": A + B}
    if a.diag_no_obj:
        cfgs["A−obj (chẩn đoán)"] = [c for c in A if c not in OBJ]
        cfgs["A+B−obj (chẩn đoán)"] = [c for c in A + B if c not in OBJ]
    os.makedirs(a.out, exist_ok=True)
    rows = []
    for scope in a.scopes.split(","):
        d = ev.prepare(df, "bola", scope, 0.0)
        chunks = sorted(d["chunk"].unique())
        for fi, f in enumerate(folds(chunks)):
            tr = d[d["chunk"].isin(f["train"])]; va = d[d["chunk"].isin(f["val"])]
            te = d[d["chunk"].isin(f["test"])]
            tr = tr[~((tr["y"] == 1) & tr["variant_group"].str.startswith("holdout:")
                      & ~tr["variant_group"].isin(seen))]
            teu = te[(te["y"] == 0) | (te["variant_group"].str.startswith("holdout:")
                                       & ~te["variant_group"].isin(seen))]
            if tr["y"].sum() < 3 or teu["y"].sum() < 3:
                continue
            for name, cols in cfgs.items():
                for seed in range(a.seeds):
                    m = ev.fit(tr[cols], tr["y"].values, seed=seed)
                    thr = ev.thr_at_fpr(m.predict_proba(va[cols])[:, 1][va["y"].values == 0], a.fpr)
                    s = m.predict_proba(teu[cols])[:, 1]
                    hit = s >= thr
                    neg = teu["y"].values == 0
                    fpr_real = float(hit[neg].mean())
                    posdf = teu[teu["y"] == 1].assign(hit=hit[~neg])
                    for vg, g in posdf.groupby("variant_group"):
                        byrun = g.groupby("run_id")["hit"].any()
                        rows.append({"scope": scope, "fold": fi, "cfg": name, "seed": seed, "variant": vg,
                                     "n_win": int(len(g)), "win_hit": int(g["hit"].sum()),
                                     "n_runs": int(len(byrun)), "runs_hit": int(byrun.sum()),
                                     "n_req_med": float(g["n_req"].median()), "fpr": fpr_real})
            print(f"[var] scope={scope} fold={fi} xong", flush=True)
    json.dump(rows, open(os.path.join(a.out, "rows.json"), "w"), indent=1)

    L = ["# Recall theo từng biến thể chưa thấy (train chỉ burst → test slow-drip)", "",
         "Gộp mọi mốc rolling-origin (test các mốc rời nhau) và các seed. "
         "Recall cửa sổ = tỉ lệ cửa sổ dương bị gắn cờ tại ngưỡng FPR 1% (chọn trên val); "
         "recall lượt = tỉ lệ lượt có ≥1 cửa sổ bị gắn cờ. Đề cương mục 7 yêu cầu ≥ 0,70.", ""]
    for scope in a.scopes.split(","):
        rs = [r for r in rows if r["scope"] == scope]
        if not rs:
            continue
        L += [f"## Phạm vi `{scope}`", "",
              "| Cấu hình | Biến thể | Recall cửa sổ | Recall lượt | n_req trung vị / cửa sổ | FPR thực TB |",
              "|---|---|---|---|---|---|"]
        for name in cfgs:
            for vg in sorted({r["variant"] for r in rs}):
                x = [r for r in rs if r["cfg"] == name and r["variant"] == vg]
                if not x:
                    continue
                L.append(f"| {name} | {vg} | {sum(r['win_hit'] for r in x)/sum(r['n_win'] for r in x):.3f} | "
                         f"{sum(r['runs_hit'] for r in x)/sum(r['n_runs'] for r in x):.3f} | "
                         f"{np.median([r['n_req_med'] for r in x]):.1f} | {np.mean([r['fpr'] for r in x]):.4f} |")
            x = [r for r in rs if r["cfg"] == name]
            L.append(f"| **{name}** | **gộp 4 biến thể** | **{sum(r['win_hit'] for r in x)/sum(r['n_win'] for r in x):.3f}** | "
                     f"**{sum(r['runs_hit'] for r in x)/sum(r['n_runs'] for r in x):.3f}** | | |")
        L.append("")
    open(os.path.join(a.out, "variant_report.md"), "w").write("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
