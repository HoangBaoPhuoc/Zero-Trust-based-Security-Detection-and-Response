#!/usr/bin/env python3
"""Giai đoạn C — kiểm độ ổn định của ablation A / B / A+B bằng rolling-origin CV.

KHÔNG đổi định nghĩa nhóm A/B, mô hình hay siêu tham số: dùng lại nguyên `fit`,
`prepare`, `V2_A`, `V2_B` từ `ml/evaluate.py`. Chỉ lặp phép đánh giá trên nhiều
mốc thời gian (mỗi mốc: train = các khúc trước, 1 khúc val, 1 khúc đệm, 3 khúc
test) và nhiều seed, để xem "A+B > A" có ổn định hay chỉ là may rủi của một lần
chia. Mốc cuối trùng đúng phép chia mặc định của evaluate.py.

  python3 ml/cv_ablation.py --features "results/final/features_v2/*.csv.gz" \
          --out results/final/cv_ablation --seeds 5
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np
from sklearn.metrics import average_precision_score

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402


def folds(chunks, test_n=3, first_test=10, step=3):
    out = []
    s = first_test
    while s + test_n <= len(chunks):
        v = ev.VAL_CHUNKS
        out.append({"train": chunks[:s - 1 - v], "val": chunks[s - 1 - v:s - 1], "buffer": [chunks[s - 1]],
                    "test": chunks[s:s + test_n]})
        s += step
    # luôn thêm mốc cuối (= phép chia mặc định) nếu chưa có
    v = ev.VAL_CHUNKS
    last = {"train": chunks[:-(4 + v)], "val": chunks[-(4 + v):-4], "buffer": [chunks[-4]], "test": chunks[-3:]}
    if not out or out[-1]["test"] != last["test"]:
        out.append(last)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=5)
    ap.add_argument("--boot", type=int, default=300)
    ap.add_argument("--scopes", default="all,user,same-user")
    ap.add_argument("--target", default="bola")
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--warmup-sec", type=float, default=0.0)
    a = ap.parse_args()

    df, fmt = ev.load(a.features)
    assert fmt == "v2", "script này dành cho bảng v2"
    A, B = ev.V2_A, ev.V2_B
    cfgs = {"A": A, "B": B, "A+B": A + B}
    os.makedirs(a.out, exist_ok=True)
    rows = []
    for scope in a.scopes.split(","):
        d = ev.prepare(df, a.target, scope, a.warmup_sec)
        chunks = sorted(d["chunk"].unique())
        for fi, f in enumerate(folds(chunks)):
            tr = d[d["chunk"].isin(f["train"])]; va = d[d["chunk"].isin(f["val"])]
            te = d[d["chunk"].isin(f["test"])]
            if tr["y"].sum() < 3 or te["y"].sum() < 3 or (te["y"] == 0).sum() < 100:
                print(f"[cv] scope={scope} fold={fi} bỏ qua (ít mẫu)", flush=True)
                continue
            for seed in range(a.seeds):
                sc, rec = {}, {}
                for name, cols in cfgs.items():
                    m = ev.fit(tr[cols], tr["y"].values, seed=seed)
                    thr = ev.thr_at_fpr(m.predict_proba(va[cols])[:, 1][va["y"].values == 0], a.fpr)
                    s = m.predict_proba(te[cols])[:, 1]
                    sc[name] = s
                    pred = s >= thr
                    rec[name] = float(pred[te["y"].values == 1].mean())
                ci = ev.block_bootstrap_diff(te, sc["A+B"], sc["A"], a.boot, seed=seed) if seed == 0 else None
                r = {"scope": scope, "fold": fi, "seed": seed, "test_chunks": f["test"],
                     "test_pos": int(te["y"].sum()), "test_pos_runs": int(te.loc[te["y"] == 1, "run_id"].nunique()),
                     **{f"prauc_{n}": float(average_precision_score(te["y"], s)) for n, s in sc.items()},
                     **{f"recall_{n}": v for n, v in rec.items()}, "ci_AB_minus_A": ci}
                r["diff_AB_minus_A"] = r["prauc_A+B"] - r["prauc_A"]
                rows.append(r)
                print(f"[cv] {scope:9s} fold={fi} seed={seed} A={r['prauc_A']:.4f} B={r['prauc_B']:.4f} "
                      f"A+B={r['prauc_A+B']:.4f} diff={r['diff_AB_minus_A']:+.4f}", flush=True)
    json.dump(rows, open(os.path.join(a.out, "cv_rows.json"), "w"), indent=1, ensure_ascii=False)

    lines = ["# Ablation A / B / A+B qua rolling-origin CV", "",
             f"Seeds: {a.seeds}. Không đổi đặc trưng/mô hình/siêu tham số so với evaluate.py.", ""]
    for scope in a.scopes.split(","):
        rs = [r for r in rows if r["scope"] == scope]
        if not rs:
            continue
        lines += [f"## Phạm vi `{scope}`", "",
                  "| Mốc | test_pos_runs | PR-AUC A | PR-AUC B | PR-AUC A+B | A+B−A (TB±sd seed) | CI 95% (seed 0) |",
                  "|---|---|---|---|---|---|---|"]
        nwin = 0
        fold_means = []
        for fi in sorted({r["fold"] for r in rs}):
            fr = [r for r in rs if r["fold"] == fi]
            g = lambda k: np.mean([r[k] for r in fr])
            dd = [r["diff_AB_minus_A"] for r in fr]
            ci = next((r["ci_AB_minus_A"] for r in fr if r["ci_AB_minus_A"]), None)
            fold_means.append(np.mean(dd))
            nwin += 1
            lines.append(f"| {fi} ({fr[0]['test_chunks'][0][:5]}–{fr[0]['test_chunks'][-1][:5]}) | {fr[0]['test_pos_runs']} | "
                         f"{g('prauc_A'):.4f} | {g('prauc_B'):.4f} | {g('prauc_A+B'):.4f} | "
                         f"{np.mean(dd):+.4f} ± {np.std(dd):.4f} | {ci} |")
        pos = sum(1 for x in fold_means if x > 0)
        lines += ["", f"A+B > A ở **{pos}/{len(fold_means)}** mốc; chênh PR-AUC trung bình giữa các mốc = "
                      f"{np.mean(fold_means):+.4f}.", "",
                  f"Recall tại FPR 1% (ngưỡng val), trung bình: A={np.mean([r['recall_A'] for r in rs]):.3f}, "
                  f"B={np.mean([r['recall_B'] for r in rs]):.3f}, A+B={np.mean([r['recall_A+B'] for r in rs]):.3f}", ""]
    open(os.path.join(a.out, "cv_report.md"), "w").write("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
