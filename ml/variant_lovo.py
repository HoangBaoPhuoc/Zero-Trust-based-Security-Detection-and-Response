#!/usr/bin/env python3
"""Giai đoạn C — recall trên biến thể chưa thấy theo kiểu LEAVE-ONE-VARIANT-OUT (LOVO).

Bổ sung cho `variant_analysis.py` (giao thức P0: train CHỈ burst, test slow-drip). Ở đây mỗi lần
giữ riêng MỘT biến thể (trong 8: 4 burst + 4 slow-drip) làm test; mọi dương của biến thể đó bị loại
khỏi train, mô hình học trên 7 biến thể còn lại. Vẫn thoả "biến thể không có trong tập huấn luyện"
(đề cương mục 7) nhưng train đa dạng hơn P0.

Lưu ý trung thực: giao thức này được thêm SAU khi đã thấy P0 chưa đạt; báo cáo phải nêu cả hai.
Ngưỡng FPR 1% chọn trên các khúc val (không dùng dương). Rolling-origin như cv_ablation.

  python3 ml/variant_lovo.py --features "results/final/features_v2/*.csv.gz" --out results/final/variant_lovo
"""
from __future__ import annotations
import argparse, json, os, sys
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from cv_ablation import folds  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--scopes", default="all,user,same-user")
    ap.add_argument("--fpr", type=float, default=0.01)
    a = ap.parse_args()
    df, fmt = ev.load(a.features)
    A, B = ev.V2_A, ev.V2_B
    cfgs = {"A": A, "A+B": A + B}
    os.makedirs(a.out, exist_ok=True)
    rows = []
    for scope in a.scopes.split(","):
        d = ev.prepare(df, "bola", scope, 0.0)
        variants = sorted(v for v in d.loc[d["y"] == 1, "variant_group"].unique() if v)
        chunks = sorted(d["chunk"].unique())
        for fi, f in enumerate(folds(chunks)):
            tr0 = d[d["chunk"].isin(f["train"])]; va = d[d["chunk"].isin(f["val"])]
            te0 = d[d["chunk"].isin(f["test"])]
            for held in variants:
                tr = tr0[~((tr0["y"] == 1) & (tr0["variant_group"] == held))]
                te = te0[(te0["y"] == 0) | (te0["variant_group"] == held)]
                if tr["y"].sum() < 3 or te["y"].sum() < 3:
                    continue
                for name, cols in cfgs.items():
                    for seed in range(a.seeds):
                        m = ev.fit(tr[cols], tr["y"].values, seed=seed)
                        thr = ev.thr_at_fpr(m.predict_proba(va[cols])[:, 1][va["y"].values == 0], a.fpr)
                        hit = m.predict_proba(te[cols])[:, 1] >= thr
                        neg = te["y"].values == 0
                        pos = te[te["y"] == 1].assign(hit=hit[~neg])
                        byrun = pos.groupby("run_id")["hit"].any()
                        rows.append({"scope": scope, "fold": fi, "cfg": name, "seed": seed, "variant": held,
                                     "n_win": int(len(pos)), "win_hit": int(pos["hit"].sum()),
                                     "n_runs": int(len(byrun)), "runs_hit": int(byrun.sum()),
                                     "fpr": float(hit[neg].mean())})
        print(f"[lovo] scope={scope} xong", flush=True)
    json.dump(rows, open(os.path.join(a.out, "rows.json"), "w"), indent=1)
    L = ["# Recall biến thể chưa thấy — leave-one-variant-out", "",
         "Mỗi dòng: giữ riêng biến thể đó làm test, train trên 7 biến thể còn lại. Gộp mọi mốc rolling-origin và seed. "
         "Đề cương mục 7: ≥ 0,70.", ""]
    for scope in a.scopes.split(","):
        rs = [r for r in rows if r["scope"] == scope]
        if not rs:
            continue
        L += [f"## Phạm vi `{scope}`", "", "| Cấu hình | Biến thể giữ lại | Recall cửa sổ | Recall lượt | FPR thực TB |", "|---|---|---|---|---|"]
        for name in cfgs:
            for vg in sorted({r["variant"] for r in rs}):
                x = [r for r in rs if r["cfg"] == name and r["variant"] == vg]
                if x:
                    L.append(f"| {name} | {vg} | {sum(r['win_hit'] for r in x)/sum(r['n_win'] for r in x):.3f} | "
                             f"{sum(r['runs_hit'] for r in x)/sum(r['n_runs'] for r in x):.3f} | {np.mean([r['fpr'] for r in x]):.4f} |")
            for lab, sel in (("4 slow-drip", lambda v: v.startswith("holdout:")), ("4 burst", lambda v: v.startswith("train:")),
                             ("cả 8", lambda v: True)):
                x = [r for r in rs if r["cfg"] == name and sel(r["variant"])]
                if x:
                    L.append(f"| **{name}** | **gộp {lab}** | **{sum(r['win_hit'] for r in x)/sum(r['n_win'] for r in x):.3f}** | "
                             f"**{sum(r['runs_hit'] for r in x)/sum(r['n_runs'] for r in x):.3f}** | |")
        L.append("")
    open(os.path.join(a.out, "variant_lovo_report.md"), "w").write("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
