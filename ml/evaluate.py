#!/usr/bin/env python3
"""Giai đoạn C — đánh giá mô hình phát hiện BOLA theo đúng đề cương KLTN
(mục 6, Bước 4; mục 7 tiêu chí nghiệm thu).

  - Ba cấu hình: baseline luật ngưỡng, chỉ nhóm A, nhóm A+B (XGBoost).
  - Chia theo THỜI GIAN theo khúc, có khúc đệm (buffer) giữa train và test;
    ngưỡng FPR 1% chọn trên khúc validation (khúc train cuối), không trên test.
  - PR-AUC, recall tại FPR 1%; CI bootstrap 95% cho chênh lệch PR-AUC, lấy
    mẫu lại theo LƯỢT tấn công (dương) và theo khối entity×giờ (âm).
  - Đối chứng âm (xáo nhãn train), kiểm biến thể chưa thấy (bỏ dương
    `holdout:*` khỏi train), độ quan trọng đặc trưng (đóng góp SHAP của XGBoost).
  - Ba phạm vi âm: `all` (mọi entity), `user` (chỉ người dùng), `same-user`
    (chỉ entity từng là kẻ tấn công) — `same-user` là phép kiểm shortcut:
    nếu kết quả chỉ đẹp ở `all`, mô hình đang phân biệt LOẠI entity chứ
    không phải hành vi tấn công.

Đọc được cả bảng v2 (`ml/features_v2.py`) lẫn bảng Giai đoạn B
(`*__features_w{60,300,...}.csv.gz` trong c2-export/c3-export).

  python3 ml/evaluate.py --features "results/c4/features_v2/*.csv.gz" --out results/c4/eval
  python3 ml/evaluate.py --features "c2-export/*_w300.csv.gz" --out /tmp/eval_legacy
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import re
import sys

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_curve

try:
    from xgboost import XGBClassifier, DMatrix
    HAVE_XGB = True
except ImportError:          # máy chưa cài xgboost vẫn chạy được, ghi rõ trong kết quả
    from sklearn.ensemble import HistGradientBoostingClassifier
    HAVE_XGB = False

V2_A = ["n_req", "pct_4xx", "pct_5xx", "n_path", "path_entropy", "rw_ratio", "gap_mean", "gap_cv",
        "bytes_sum", "bytes_max", "rt_p95", "n_obj", "n_obj_new", "frac_obj_new"]
V2_B = ["n_dst", "n_pair", "n_pair_new", "deny_count", "deny_rate", "xcloud_ratio",
        "n_xcloud_pair_new", "stepup_present", "posture_bad",
        "n_route", "n_route_new_ent", "edge_entropy"]
V2_BASELINES = ["deny_rate", "n_obj_new"]

# Đặc trưng LỊCH SỬ theo entity (nhân quả: chỉ dùng cửa sổ có window_end ≤ cửa sổ hiện tại).
# Lý do: biến thể slow-drip chậm chạm ít đối tượng mỗi cửa sổ 5 phút nên các đặc trưng đếm
# (n_obj, n_obj_new) không phân biệt được với lưu lượng lành tính; nhưng kẻ tấn công vẫn chạm
# đối tượng mới đều đặn trong 30 phút–2 giờ, lệch so với mức nền của chính entity đó (6 giờ).
# Tính từ bảng đặc trưng có sẵn, không đọc lại log thô. Tắt bằng ZT_NO_HIST=1 để tái lập số cũ.
USE_HIST = os.environ.get("ZT_NO_HIST", "") != "1"
HIST_A = ["obj_dens", "new_per_req", "z_new30", "base6h_newobj",
          "r30m_newobj_mean", "r30m_newobj_max", "r30m_new_active", "r30m_nobj_mean",
          "r2h_newobj_mean", "r2h_newobj_max", "r2h_new_active", "r2h_nobj_mean"]   # quan hệ người dùng–đối tượng → nhóm A
HIST_B = ["r30m_deny_mean", "r2h_deny_mean"]                                          # quyết định ủy quyền → nhóm B
# Nhóm lịch sử mở rộng (thử cho biến thể slow-drip, đề cương mục 7). Vẫn nhân quả (chỉ dùng cửa sổ đã
# đóng của chính entity) và tính từ bảng đặc trưng có sẵn. MẶC ĐỊNH TẮT (thử 10/11: recall biến thể chưa thấy giảm, xem results/final/variant_analysis_hist2); bật bằng ZT_HIST2=1.
USE_HIST2 = USE_HIST and os.environ.get("ZT_HIST2", "") == "1"
HIST2_A = ["r10m_newobj_mean", "r10m_new_active", "r1h_newobj_mean", "r1h_new_active",
           "r2h_obj_active", "z_new2h", "r30m_req_mean", "req_ratio30", "r30m_4xx_mean",
           "r2h_4xx_mean", "r30m_nobj_max", "new_rate30"]
HIST2_B = ["r2h_route_new_mean", "r30m_route_new_mean"]
# Đặc trưng "đối tượng từng được người dùng KHÁC truy cập" (xem ml/xuser_extract.py). MẶC ĐỊNH TẮT; bật bằng ZT_XUSER=1.
USE_XUSER = os.environ.get("ZT_XUSER", "") == "1"
XUSER_A = ["n_obj_xuser", "frac_obj_xuser", "n_obj_new_xuser"]
XUSER_FILE = os.environ.get("ZT_XUSER_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                                           "results", "final", "xuser_feats.csv.gz"))
if USE_HIST:
    V2_A = V2_A + HIST_A + (HIST2_A if USE_HIST2 else [])
    V2_B = V2_B + HIST_B + (HIST2_B if USE_HIST2 else [])
if USE_XUSER:
    V2_A = V2_A + XUSER_A


def add_history_features(df: pd.DataFrame) -> pd.DataFrame:
    """Thêm đặc trưng lịch sử theo entity vào bảng v2. Trả về bảng giữ NGUYÊN thứ tự hàng ban đầu."""
    df = df.copy()
    df["_row"] = np.arange(len(df))
    d = df.sort_values(["entity", "window_end"]).copy()
    d["_t"] = pd.to_datetime(d["window_end"], unit="s")
    d["_new_active"] = (d["n_obj_new"] > 0).astype(float)
    d["obj_dens"] = d["n_obj"] / d["n_req"].clip(lower=1)
    d["new_per_req"] = d["n_obj_new"] / d["n_req"].clip(lower=1)
    g = d.set_index("_t").groupby("entity")
    for tag, win in (("30m", "30min"), ("2h", "2h")):
        d[f"r{tag}_newobj_mean"] = g["n_obj_new"].rolling(win).mean().values
        d[f"r{tag}_newobj_max"] = g["n_obj_new"].rolling(win).max().values
        d[f"r{tag}_new_active"] = g["_new_active"].rolling(win).mean().values
        d[f"r{tag}_deny_mean"] = g["deny_rate"].rolling(win).mean().values
        d[f"r{tag}_nobj_mean"] = g["n_obj"].rolling(win).mean().values
    d["base6h_newobj"] = g["n_obj_new"].rolling("6h").mean().values
    bstd = g["n_obj_new"].rolling("6h").std().fillna(0).values
    d["z_new30"] = (d["r30m_newobj_mean"] - d["base6h_newobj"]) / (bstd + 0.5)
    if USE_HIST2:
        d["_obj_active"] = (d["n_obj"] > 0).astype(float)
        d["_route_new"] = (d["n_route_new_ent"] > 0).astype(float)
        g = d.set_index("_t").groupby("entity")
        for tag, win in (("10m", "10min"), ("1h", "1h")):
            d[f"r{tag}_newobj_mean"] = g["n_obj_new"].rolling(win).mean().values
            d[f"r{tag}_new_active"] = g["_new_active"].rolling(win).mean().values
        d["r2h_obj_active"] = g["_obj_active"].rolling("2h").mean().values
        d["r30m_req_mean"] = g["n_req"].rolling("30min").mean().values
        d["req_ratio30"] = d["r30m_req_mean"] / (g["n_req"].rolling("6h").mean().values + 1.0)
        d["r30m_4xx_mean"] = g["pct_4xx"].rolling("30min").mean().values
        d["r2h_4xx_mean"] = g["pct_4xx"].rolling("2h").mean().values
        d["r30m_nobj_max"] = g["n_obj"].rolling("30min").max().values
        d["new_rate30"] = g["n_obj_new"].rolling("30min").sum().values / 5.0   # cửa sổ 300 s chồng 5 lần
        d["z_new2h"] = (d["r2h_newobj_mean"] - d["base6h_newobj"]) / (bstd + 0.5)
        d["r30m_route_new_mean"] = g["_route_new"].rolling("30min").mean().values
        d["r2h_route_new_mean"] = g["_route_new"].rolling("2h").mean().values
        d = d.drop(columns=["_obj_active", "_route_new"])
    d = d.drop(columns=["_t", "_new_active"]).sort_values("_row")
    return d.drop(columns=["_row"]).reset_index(drop=True)
LEGACY_A = ["n_path", "n_target", "n_actionclass", "rw_ratio", "gap_mean", "gap_var", "code_4xx",
            "code_5xx", "ust_p95", "ust_max", "rt_p95", "n_actions", "bytes_max", "bytes_sum"]
LEGACY_B = ["deny_count", "deny_rate", "n_dest", "reason_kinds", "stepup_present", "posture_bad"]
LEGACY_BASELINES = ["deny_rate", "n_target"]
USER_RE = re.compile(r"^(testuser|victim|merchant|stepup|operator|ghost|attacker|analyst|demo)")


def load(pattern: str) -> tuple[pd.DataFrame, str]:
    files = sorted(glob.glob(pattern))
    if not files:
        sys.exit(f"không có file nào khớp {pattern}")
    df = pd.concat([pd.read_csv(f) for f in files], ignore_index=True)
    fmt = "v2" if "n_obj_new" in df.columns else "legacy"
    if fmt == "v2" and USE_XUSER:
        xf = pd.read_csv(XUSER_FILE)
        df = df.merge(xf, on=["chunk_id", "window_start", "entity"], how="left")
        df[XUSER_A] = df[XUSER_A].fillna(0)
    if fmt == "v2" and USE_HIST:
        df = add_history_features(df)
    if "entity_type" not in df.columns:
        df["entity_type"] = np.where(df["entity"].astype(str).str.match(USER_RE), "user", "workload")
    for c in ("scenario", "variant_group", "run_id"):
        df[c] = df[c].fillna("").astype(str)
    df["chunk"] = df["chunk_id"].astype(str).str[:5]
    ws = "window_start" if "window_start" in df.columns else "wstart"
    df["hour_block"] = (df[ws] // 3600).astype(int)
    return df, fmt


def prepare(df: pd.DataFrame, target: str, scope: str, warmup_sec: float) -> pd.DataFrame:
    d = df[df["label"] != "attack_idle"]
    d = d[~((d["label"] == "attack") & (d["scenario"] != target))]   # họ khác: ngoài phạm vi ML
    if warmup_sec and "hist_sec" in d.columns:
        d = d[d["hist_sec"] >= warmup_sec]
    if scope == "user":
        d = d[d["entity_type"] == "user"]
    elif scope == "same-user":
        attackers = set(d.loc[d["label"] == "attack", "entity"])
        d = d[d["entity"].isin(attackers)]
    d = d.copy()
    d["y"] = (d["label"] == "attack").astype(int)
    return d


# Số khúc validation để chọn ngưỡng FPR 1%. Với 1 khúc (≈6 lượt dương, ngưỡng lệch) FPR thực trên test
# tới 2%; dùng 3 khúc cho ngưỡng ổn định hơn. ZT_VAL_CHUNKS=1 tái lập số cũ.
VAL_CHUNKS = int(os.environ.get("ZT_VAL_CHUNKS", "3"))


def split_by_chunk(d: pd.DataFrame, test_chunks: int, buffer_chunks: int):
    chunks = sorted(d["chunk"].unique())
    if len(chunks) < test_chunks + buffer_chunks + VAL_CHUNKS + 1:
        sys.exit(f"cần ≥ {test_chunks + buffer_chunks + VAL_CHUNKS + 1} khúc, chỉ có {chunks}")
    test = chunks[-test_chunks:]
    train = chunks[:-(test_chunks + buffer_chunks)]
    v = VAL_CHUNKS
    return d[d["chunk"].isin(train[:-v])], d[d["chunk"].isin(train[-v:])], d[d["chunk"].isin(test)], \
        {"train": train[:-v], "val": train[-v:], "buffer": chunks[len(train):-test_chunks], "test": test}


# Siêu tham số XGBoost. Mặc định = bản đã dùng cho mọi kết quả trước 10/11. ZT_XGB_PARAMS=<file json>
# nạp bộ tham số chọn bằng ml/select_params.py (chọn trên VALIDATION, không nhìn test).
XGB_PARAMS = dict(n_estimators=400, max_depth=4, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8)
if os.environ.get("ZT_XGB_PARAMS"):
    XGB_PARAMS.update(json.load(open(os.environ["ZT_XGB_PARAMS"])))


def fit(X, y, seed=0):
    spw = (len(y) - y.sum()) / max(y.sum(), 1)
    if HAVE_XGB:
        m = XGBClassifier(**XGB_PARAMS, scale_pos_weight=spw, eval_metric="aucpr",
                          random_state=seed, n_jobs=4)
    else:
        m = HistGradientBoostingClassifier(max_depth=4, learning_rate=0.05, max_iter=400,
                                           class_weight="balanced", random_state=seed)
    return m.fit(X, y)


def recall_at_fpr(y, s, fpr=0.01) -> float:
    f, t, _ = roc_curve(y, s)
    return float(np.interp(fpr, f, t))


def detection_delay(te: pd.DataFrame, pred) -> dict:
    """Độ trễ phát hiện theo lượt: giây từ cửa sổ dương đầu tiên của lượt tới cửa sổ đầu tiên bị gắn cờ.
    Recall theo lượt cao gần như theo cấu trúc nếu lượt dài; số này cho biết phát hiện sớm hay muộn."""
    ws = "window_start" if "window_start" in te.columns else "wstart"
    pos = te.loc[te["y"] == 1, ["run_id", ws]].assign(hit=pred[te["y"].values == 1])
    first_pos = pos.groupby("run_id")[ws].min()
    first_hit = pos[pos["hit"]].groupby("run_id")[ws].min()
    d = (first_hit - first_pos.loc[first_hit.index]).clip(lower=0)
    if d.empty:
        return {"n_runs_detected": 0}
    return {"n_runs_detected": int(len(d)), "median": float(d.median()),
            "p90": float(d.quantile(0.9)), "max": float(d.max())}


def thr_at_fpr(y_neg_scores, fpr=0.01) -> float:
    return float(np.quantile(y_neg_scores, 1 - fpr)) if len(y_neg_scores) else 1.0


def block_bootstrap_diff(te: pd.DataFrame, s1, s2, n=1000, seed=0):
    """CI 95% của PR-AUC(s1) − PR-AUC(s2). Dương lấy lại theo run_id (các cửa
    sổ cùng một lượt không độc lập — đề cương: CI ở mức lần chạy tấn công);
    âm lấy lại theo khối (entity, giờ)."""
    rng = np.random.default_rng(seed)
    pos_groups = te[te["y"] == 1].groupby("run_id").indices
    neg_groups = te[te["y"] == 0].groupby(["entity", "hour_block"]).indices
    pos_keys, neg_keys = list(pos_groups), list(neg_groups)
    if len(pos_keys) < 2:
        return None
    pos_idx = te.index[te["y"] == 1]; neg_idx = te.index[te["y"] == 0]
    loc = {i: k for k, i in enumerate(te.index)}
    out = []
    for _ in range(n):
        rows = [loc[pos_idx[j]] for k in rng.choice(len(pos_keys), len(pos_keys))
                for j in pos_groups[pos_keys[k]]]
        rows += [loc[neg_idx[j]] for k in rng.choice(len(neg_keys), len(neg_keys))
                 for j in neg_groups[neg_keys[k]]]
        rows = np.array(rows); y = te["y"].values[rows]
        out.append(average_precision_score(y, s1[rows]) - average_precision_score(y, s2[rows]))
    lo, hi = np.percentile(out, [2.5, 97.5])
    return [round(float(lo), 4), round(float(hi), 4)]


def top_features(model, X: pd.DataFrame, k=8):
    if not HAVE_XGB:
        return {}
    contrib = model.get_booster().predict(DMatrix(X), pred_contribs=True)[:, :-1]
    imp = pd.Series(np.abs(contrib).mean(axis=0), index=X.columns).sort_values(ascending=False)
    return {f: round(float(v), 4) for f, v in imp.head(k).items()}


def evaluate_scope(df, fmt, scope, args) -> dict:
    A, B = (V2_A, V2_B) if fmt == "v2" else (LEGACY_A, LEGACY_B)
    baselines = V2_BASELINES if fmt == "v2" else LEGACY_BASELINES
    d = prepare(df, args.target, scope, args.warmup_sec)
    tr, va, te, chunks = split_by_chunk(d, args.test_chunks, args.buffer_chunks)
    res = {"scope": scope, "chunks": chunks,
           "n": {k: {"windows": int(len(x)), "pos": int(x["y"].sum()),
                     "pos_runs": int(x.loc[x["y"] == 1, "run_id"].nunique())}
                 for k, x in (("train", tr), ("val", va), ("test", te))},
           "base_rate_test": round(float(te["y"].mean()), 5)}
    res["positive_variants"] = {
        name: x.loc[x["y"] == 1, "variant_group"].value_counts().to_dict()
        for name, x in (("train", tr), ("val", va), ("test", te))
    }
    if tr["y"].sum() < 3 or te["y"].sum() < 3 or (te["y"] == 0).sum() < 100:
        res["skipped"] = "quá ít dương/âm để đánh giá"
        return res
    scores, configs = {}, {}
    for b in baselines:
        scores[f"baseline:{b}"] = te[b].values.astype(float)
    for name, cols in (("A", A), ("A+B", A + B)):
        m = fit(tr[cols], tr["y"].values)
        thr = thr_at_fpr(m.predict_proba(va[cols])[:, 1][va["y"].values == 0], args.fpr)
        s = m.predict_proba(te[cols])[:, 1]
        scores[name] = s
        configs[name] = {"model": m, "cols": cols, "thr": thr}
    for name, s in scores.items():
        r = {"pr_auc": round(float(average_precision_score(te["y"], s)), 4),
             "recall_at_fpr_oracle": round(recall_at_fpr(te["y"].values, s, args.fpr), 4)}
        if name in configs:
            pred = s >= configs[name]["thr"]
            r["recall_at_val_thr"] = round(float(pred[te["y"].values == 1].mean()), 4)
            r["fpr_at_val_thr"] = round(float(pred[te["y"].values == 0].mean()), 4)
            pos_runs = te.loc[te["y"] == 1].assign(hit=pred[te["y"].values == 1]).groupby("run_id")["hit"].any()
            r["run_recall_at_val_thr"] = round(float(pos_runs.mean()), 4)
            r["detection_delay_sec"] = detection_delay(te, pred)
        res.setdefault("metrics", {})[name] = r
    best_base = max(baselines, key=lambda b: res["metrics"][f"baseline:{b}"]["pr_auc"])
    res["ci_pr_auc_AB_minus_A"] = block_bootstrap_diff(te, scores["A+B"], scores["A"], args.boot)
    res["ci_pr_auc_AB_minus_baseline"] = block_bootstrap_diff(
        te, scores["A+B"], scores[f"baseline:{best_base}"], args.boot)
    res["best_baseline"] = best_base
    # đối chứng âm: xáo nhãn train, chấm trên test thật
    yshuf = np.random.default_rng(1).permutation(tr["y"].values)
    nc = fit(tr[A + B], yshuf).predict_proba(te[A + B])[:, 1]
    res["negative_control_pr_auc"] = round(float(average_precision_score(te["y"], nc)), 4)
    # biến thể chưa thấy: bỏ dương holdout:* khỏi train, đo recall trên dương holdout:* của test
    tr_seen = tr[~((tr["y"] == 1) & tr["variant_group"].str.startswith("holdout:"))]
    te_unseen = te[(te["y"] == 0) | te["variant_group"].str.startswith("holdout:")]
    if tr_seen["y"].sum() >= 3 and te_unseen["y"].sum() >= 3:
        cols = A + B
        m = fit(tr_seen[cols], tr_seen["y"].values)
        thr = thr_at_fpr(m.predict_proba(va[cols])[:, 1][va["y"].values == 0], args.fpr)
        s = m.predict_proba(te_unseen[cols])[:, 1]
        res["unseen_variant"] = {
            "pos_test": int(te_unseen["y"].sum()),
            "recall_at_val_thr": round(float((s >= thr)[te_unseen["y"].values == 1].mean()), 4),
            "fpr_at_val_thr": round(float((s >= thr)[te_unseen["y"].values == 0].mean()), 4),
            "recall_at_fpr_oracle": round(recall_at_fpr(te_unseen["y"].values, s, args.fpr), 4)}
    else:
        res["unseen_variant"] = "không đủ dương để tách biến thể train/holdout"
    res["top_features_AB"] = top_features(configs["A+B"]["model"], te[A + B])
    if args.save_model and scope == args.save_scope:
        res["saved_model"] = save_model(configs["A+B"], fmt, scope, args)
    return res


def save_model(cfg: dict, fmt: str, scope: str, args) -> str:
    """Đóng gói mô hình A+B đã huấn luyện cho Bước 5 (dịch vụ chấm điểm shadow
    mode). Lưu kèm thứ tự cột đặc trưng và ngưỡng FPR 1% chọn trên validation —
    `ml/score.py` nạp lại đúng ba thứ này để chấm điểm log trực tuyến giống hệt
    lúc huấn luyện. Không lưu dữ liệu, chỉ artifact mô hình."""
    import joblib
    os.makedirs(args.model_out, exist_ok=True)
    path = os.path.join(args.model_out, "bola_detector.joblib")
    joblib.dump({
        "model": cfg["model"],
        "feature_cols": cfg["cols"],
        "threshold": cfg["thr"],
        "format": fmt,
        "scope": scope,
        "fpr_target": args.fpr,
        "backend": "xgboost" if HAVE_XGB else "sklearn-hgb",
        "history": USE_HIST,
        "history2": USE_HIST2,
        "xuser": USE_XUSER,
        "warmup_sec": args.warmup_sec,
        "xgb_params": XGB_PARAMS.copy(),
    }, path)
    return path


def verdict(r: dict, fpr: float) -> list[str]:
    """Đối chiếu mục 7 đề cương (chỉ phần đo được từ bảng đặc trưng)."""
    if "metrics" not in r:
        return [f"- {r.get('skipped')}"]
    m = r["metrics"]; ok = lambda b: "ĐẠT" if b else "CHƯA ĐẠT"
    ci1, ci2 = r["ci_pr_auc_AB_minus_A"], r["ci_pr_auc_AB_minus_baseline"]
    lines = [
        f"- recall A+B tại FPR {fpr:.0%} (ngưỡng chọn trên validation) ≥ 0,80: "
        f"{m['A+B']['recall_at_val_thr']} (FPR thực {m['A+B']['fpr_at_val_thr']}) → "
        f"{ok(m['A+B']['recall_at_val_thr'] >= 0.8 and m['A+B']['fpr_at_val_thr'] <= fpr)}",
        f"- recall tại FPR cố định trên ROC test (oracle, không phải ngưỡng triển khai): "
        f"{m['A+B']['recall_at_fpr_oracle']} → {ok(m['A+B']['recall_at_fpr_oracle'] >= 0.8)}",
        f"- A+B vượt A, CI 95% chênh PR-AUC không chứa 0: {ci1} → {ok(bool(ci1) and ci1[0] > 0)}",
        f"- A+B vượt baseline ({r['best_baseline']}), CI không chứa 0: {ci2} → {ok(bool(ci2) and ci2[0] > 0)}",
        f"- đối chứng âm ≈ base rate: {r['negative_control_pr_auc']} vs {r['base_rate_test']} → "
        f"{ok(r['negative_control_pr_auc'] <= 2 * r['base_rate_test'] + 0.01)}",
    ]
    uv = r["unseen_variant"]
    lines.append(f"- recall biến thể chưa thấy ≥ 0,70: " + (
        f"{uv['recall_at_val_thr']} (FPR thực {uv.get('fpr_at_val_thr', 'chưa đo')}) → "
        f"{ok(uv['recall_at_val_thr'] >= 0.7 and uv.get('fpr_at_val_thr', float('inf')) <= fpr)}"
        if isinstance(uv, dict) else uv))
    return lines


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--features", required=True, help="glob tới bảng đặc trưng (một độ rộng cửa sổ)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--target", default="bola")
    ap.add_argument("--scopes", default="all,user,same-user")
    ap.add_argument("--test-chunks", type=int, default=3)
    ap.add_argument("--buffer-chunks", type=int, default=1)
    ap.add_argument("--warmup-sec", type=float, default=1800, help="bỏ cửa sổ khi lịch sử entity còn ngắn (chỉ bảng v2)")
    ap.add_argument("--fpr", type=float, default=0.01)
    ap.add_argument("--boot", type=int, default=1000)
    ap.add_argument("--save-model", action="store_true",
                    help="đóng gói mô hình A+B (+ cột đặc trưng + ngưỡng) cho Bước 5")
    ap.add_argument("--save-scope", default="same-user",
                    help="phạm vi dùng để lưu mô hình (mặc định same-user — phép kiểm shortcut của đề cương)")
    ap.add_argument("--model-out", default=os.path.join(os.path.dirname(__file__), "model"))
    args = ap.parse_args()
    df, fmt = load(args.features)
    os.makedirs(args.out, exist_ok=True)
    results = {"format": fmt, "model": "xgboost" if HAVE_XGB else "sklearn-hgb (xgboost chưa cài)",
               "features": args.features, "scopes": {}}
    import hashlib
    import platform
    from datetime import datetime, timezone
    results["provenance"] = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "xgb_params": XGB_PARAMS,
        "history": USE_HIST, "history2": USE_HIST2, "xuser": USE_XUSER,
        "validation_chunks": VAL_CHUNKS,
        "arguments": vars(args),
        "sha256": {p: hashlib.sha256(open(p, "rb").read()).hexdigest()
                   for p in [__file__] + sorted(glob.glob(args.features))},
    }
    md = [f"# Kết quả đánh giá ({fmt}, mô hình {results['model']})", ""]
    for scope in args.scopes.split(","):
        r = evaluate_scope(df, fmt, scope, args)
        results["scopes"][scope] = r
        md += [f"## Phạm vi `{scope}`", "", f"Khúc: {r['chunks']}", f"Số mẫu: {r['n']}", ""]
        if scope != "same-user":
            md += ["> Phạm vi này còn chứa đường tắt theo LOẠI entity (kẻ tấn công so với service/"
                   "user khác). Chỉ dùng làm kết quả khi `same-user` cho kết luận tương tự.", ""]
        if "metrics" in r:
            md += ["| Cấu hình | PR-AUC | Recall@FPR (oracle) | Recall@ngưỡng val | FPR@ngưỡng val | Recall theo lượt |",
                   "|---|---|---|---|---|---|"]
            for k, v in r["metrics"].items():
                md.append(f"| {k} | {v['pr_auc']} | {v['recall_at_fpr_oracle']} | {v.get('recall_at_val_thr', '')} "
                          f"| {v.get('fpr_at_val_thr', '')} | {v.get('run_recall_at_val_thr', '')} |")
            md += ["", f"Độ trễ phát hiện A+B (giây, theo lượt): {r['metrics']['A+B'].get('detection_delay_sec')}"]
            md += ["", f"Đặc trưng quan trọng (A+B): {r['top_features_AB']}", ""]
        md += verdict(r, args.fpr) + [""]
        if r.get("saved_model"):
            md += [f"Mô hình đã đóng gói (Bước 5): `{r['saved_model']}`", ""]
    json.dump(results, open(os.path.join(args.out, "eval_result.json"), "w"), indent=2, ensure_ascii=False, default=str)
    open(os.path.join(args.out, "eval_report.md"), "w").write("\n".join(md))
    print("\n".join(md))


if __name__ == "__main__":
    main()
