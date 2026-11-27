#!/usr/bin/env python3
"""Giai đoạn C — thử hai cải tiến cho recall biến thể chưa thấy (đề cương mục 7: ≥ 0,70).

Giao thức KHÔNG ĐỔI so với `variant_analysis.py`: train chỉ burst, test trên slow-drip, ngưỡng FPR 1% chọn trên
validation, gộp mọi mốc rolling-origin và seed. Hai cải tiến, khai báo TRƯỚC khi chạy:

  1. Làm mượt điểm số theo thời gian của từng entity (nhân quả: chỉ nhìn về quá khứ): trung bình hoặc cực đại của
     k cửa sổ gần nhất, k ∈ {3, 5}. Điểm được tính trên MỌI cửa sổ của entity (kể cả cửa sổ chờ `attack_idle`,
     vốn bị loại khỏi đánh giá nhưng vẫn tồn tại khi triển khai thật), rồi mới đánh giá trên tập cửa sổ thường lệ.
  2. Tăng cường dữ liệu: với mỗi cửa sổ dương của burst trong tập train, thêm 3 bản "chậm" với hệ số 0,15 / 0,30 / 0,50
     (nhân các đặc trưng đếm, chia khoảng cách giữa các request). Hệ số cố định, KHÔNG chỉnh theo kết quả test.
     Dữ liệu holdout (slow-drip) không bao giờ vào train. Đây là xấp xỉ ở mức đặc trưng, không phải mô phỏng ở mức sự kiện.

Chọn cấu hình theo recall trên VALIDATION (không dùng test), rồi báo cả test của mọi cấu hình để minh bạch.

  python3 ml/variant_smooth_aug.py --features "results/final/features_v2/*.csv.gz" \
          --out results/final/variant_smooth_aug --scopes same-user,user,all
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from cv_ablation import folds  # noqa: E402

AUG_FACTORS = (0.15, 0.30, 0.50)
COUNT_COLS = ["n_req", "n_path", "bytes_sum", "n_obj", "n_obj_new", "n_dst", "n_pair", "n_pair_new",
              "deny_count", "n_route", "n_route_new_ent", "n_xcloud_pair_new"]
RATE_COLS = ["r30m_newobj_mean", "r30m_newobj_max", "r30m_nobj_mean", "r2h_newobj_mean", "r2h_newobj_max",
             "r2h_nobj_mean", "r30m_new_active", "r2h_new_active", "z_new30"]   # xấp xỉ: nhân hệ số chậm
SMOOTHS = [("none", None, 0), ("mean3", "mean", 3), ("mean5", "mean", 5), ("max3", "max", 3), ("max5", "max", 5)]


def prepare_full(df: pd.DataFrame, target: str, scope: str) -> pd.DataFrame:
    """Như ev.prepare nhưng GIỮ cửa sổ chờ (cờ `idle`) để làm mượt điểm số theo chuỗi thời gian đầy đủ."""
    d = df.copy()
    d["idle"] = d["label"] == "attack_idle"
    d = d[~((d["label"] == "attack") & (d["scenario"] != target))]
    if scope == "user":
        d = d[d["entity_type"] == "user"]
    elif scope == "same-user":
        attackers = set(d.loc[d["label"] == "attack", "entity"])
        d = d[d["entity"].isin(attackers)]
    d = d.copy()
    d["y"] = (d["label"] == "attack").astype(int)
    return d.reset_index(drop=True)


def smooth(df: pd.DataFrame, s: np.ndarray, mode, k: int) -> np.ndarray:
    if mode is None:
        return s
    tmp = pd.DataFrame({"e": df["entity"].values, "t": df["window_end"].values, "s": s})
    ts = tmp.sort_values(["e", "t"], kind="mergesort")
    r = ts.groupby("e")["s"].rolling(k, min_periods=1)
    sm = (r.mean() if mode == "mean" else r.max()).reset_index(level=0, drop=True)
    return sm.sort_index().values


def augment(tr: pd.DataFrame) -> pd.DataFrame:
    pos = tr[(tr["y"] == 1) & tr["variant_group"].str.startswith("train:")]
    outs = [tr]
    for f in AUG_FACTORS:
        a = pos.copy()
        for c in COUNT_COLS:
            if c in a:
                a[c] = np.round(a[c].astype(float) * f)
        a["n_req"] = a["n_req"].clip(lower=1)
        a["n_path"] = np.minimum(a["n_path"], a["n_req"])
        for c in RATE_COLS:
            if c in a:
                a[c] = a[c].astype(float) * f
        if "gap_mean" in a:
            a["gap_mean"] = a["gap_mean"].astype(float) / f
        a["frac_obj_new"] = np.where(a["n_obj"] > 0, a["n_obj_new"] / a["n_obj"].clip(lower=1), 0.0)
        a["obj_dens"] = a["n_obj"] / a["n_req"].clip(lower=1)
        a["new_per_req"] = a["n_obj_new"] / a["n_req"].clip(lower=1)
        outs.append(a)
    return pd.concat(outs, ignore_index=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--scopes", default="same-user,user,all")
    ap.add_argument("--fpr", type=float, default=0.01)
    a = ap.parse_args()
    df, fmt = ev.load(a.features)
    cols = ev.V2_A + ev.V2_B
    os.makedirs(a.out, exist_ok=True)
    rows = []
    for scope in a.scopes.split(","):
        d = prepare_full(df, "bola", scope)
        chunks = sorted(d["chunk"].unique())
        for fi, f in enumerate(folds(chunks)):
            m_tr, m_va, m_te = (d["chunk"].isin(f[k]) for k in ("train", "val", "test"))
            tr = d[m_tr & ~d["idle"]]
            tr = tr[~((tr["y"] == 1) & tr["variant_group"].str.startswith("holdout:"))]
            va, te = d[m_va], d[m_te]
            hold_te = te["variant_group"].str.startswith("holdout:")
            if tr["y"].sum() < 3 or ((~te["idle"]) & (te["y"] == 1) & hold_te).sum() < 3:
                continue
            va_neg = ((~va["idle"]) & (va["y"] == 0)).values
            va_pos = ((~va["idle"]) & (va["y"] == 1) & va["variant_group"].str.startswith("holdout:")).values
            te_neg = ((~te["idle"]) & (te["y"] == 0)).values
            te_pos = ((~te["idle"]) & (te["y"] == 1) & hold_te).values
            if va_pos.sum() == 0:
                continue
            for aug in (False, True):
                trx = augment(tr) if aug else tr
                for seed in range(a.seeds):
                    mdl = ev.fit(trx[cols], trx["y"].values, seed=seed)
                    sv = mdl.predict_proba(va[cols])[:, 1]
                    st = mdl.predict_proba(te[cols])[:, 1]
                    for name, mode, k in SMOOTHS:
                        svs, sts = smooth(va, sv, mode, k), smooth(te, st, mode, k)
                        thr = ev.thr_at_fpr(svs[va_neg], a.fpr)
                        val_hit = int((svs[va_pos] >= thr).sum())
                        hit = sts >= thr
                        pos_df = te[te_pos].assign(hit=hit[te_pos])
                        for vg, g in pos_df.groupby("variant_group"):
                            byrun = g.groupby("run_id")["hit"].any()
                            rows.append({"scope": scope, "fold": fi, "aug": aug, "smooth": name, "seed": seed,
                                         "variant": vg, "n_win": int(len(g)), "win_hit": int(g["hit"].sum()),
                                         "n_runs": int(len(byrun)), "runs_hit": int(byrun.sum()),
                                         "fpr": float(hit[te_neg].mean()),
                                         "val_n": int(va_pos.sum()), "val_hit": val_hit})
            print(f"[smooth_aug] scope={scope} fold={fi} xong", flush=True)
        json.dump(rows, open(os.path.join(a.out, "rows.json"), "w"), indent=1)

    L = ["# Làm mượt điểm số và tăng cường dữ liệu — recall biến thể chưa thấy (train chỉ burst)", "",
         "Cấu hình chọn theo recall trên VALIDATION. Test báo cho mọi cấu hình. Đề cương mục 7: ≥ 0,70.", ""]
    for scope in a.scopes.split(","):
        rs = [r for r in rows if r["scope"] == scope]
        if not rs:
            continue
        cfgs = sorted({(r["aug"], r["smooth"]) for r in rs}, key=lambda x: (x[0], [s[0] for s in SMOOTHS].index(x[1])))

        def agg(c, key_hit, key_n, unique_val=False):
            x = [r for r in rs if (r["aug"], r["smooth"]) == c]
            if unique_val:   # val_hit/val_n lặp theo biến thể → lấy một lần cho mỗi (fold, seed)
                seen, h, n = set(), 0, 0
                for r in x:
                    k2 = (r["fold"], r["seed"])
                    if k2 not in seen:
                        seen.add(k2); h += r["val_hit"]; n += r["val_n"]
                return h / n
            return sum(r[key_hit] for r in x) / sum(r[key_n] for r in x)
        stats = {c: (agg(c, "val_hit", "val_n", True), agg(c, "win_hit", "n_win"), agg(c, "runs_hit", "n_runs"),
                     float(np.mean([r["fpr"] for r in rs if (r["aug"], r["smooth"]) == c]))) for c in cfgs}
        best = max(stats, key=lambda c: stats[c][0])
        L += [f"## Phạm vi `{scope}`", "",
              "| Tăng cường | Làm mượt | Recall val | Recall test (cửa sổ) | Recall test (lượt) | FPR thực test | Chọn theo val |",
              "|---|---|---|---|---|---|---|"]
        for c in cfgs:
            v, w, rn, fp = stats[c]
            L.append(f"| {'có' if c[0] else 'không'} | {c[1]} | {v:.3f} | {w:.3f} | {rn:.3f} | {fp:.4f} | "
                     f"{'**←**' if c == best else ''} |")
        L.append("")
        L += ["Theo từng biến thể (cấu hình được chọn theo val):", "",
              "| Biến thể | Recall cửa sổ | Recall lượt |", "|---|---|---|"]
        for vg in sorted({r["variant"] for r in rs}):
            x = [r for r in rs if (r["aug"], r["smooth"]) == best and r["variant"] == vg]
            if x:
                L.append(f"| {vg} | {sum(r['win_hit'] for r in x)/sum(r['n_win'] for r in x):.3f} | "
                         f"{sum(r['runs_hit'] for r in x)/sum(r['n_runs'] for r in x):.3f} |")
        L.append("")
    open(os.path.join(a.out, "report.md"), "w").write("\n".join(L))
    print("\n".join(L))


if __name__ == "__main__":
    main()
