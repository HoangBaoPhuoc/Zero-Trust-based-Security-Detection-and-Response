#!/usr/bin/env python3
"""Select an experimental BOLA recipe using pre-test development data only.

The protocol is written before trials. No holdout:* positives are used for
training, calibration, ranking, or the reported development ablation. This
cannot undo prior inspection of historical test data: a new confirmation set
is required. Does not overwrite or deploy an existing model.
"""
import argparse
import glob
import hashlib
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score
from xgboost import XGBClassifier

import evaluate as ev
from object_context import CONTEXT_A, add_object_context, load_events

# Fractions add rounding noise and are unnecessary for the initial experiment.
CONTEXT_COLS = [c for c in CONTEXT_A if not c.startswith("ctx_frac_")]


def upper_tail_threshold(scores, tail):
    """With >= comparison, scores tied at the quantile must not inflate FPR."""
    scores = np.asarray(scores)
    if not len(scores) or not np.isfinite(scores).all() or not 0 < tail < 1:
        raise ValueError("calibration needs finite negative scores and 0 < tail < 1")
    dtype = scores.dtype if np.issubdtype(scores.dtype, np.floating) else np.dtype("float64")
    boundary = np.asarray(np.quantile(scores, 1 - tail, method="higher"), dtype=dtype)
    return float(np.nextafter(boundary, np.asarray(np.inf, dtype=dtype)))


def calibrate(frame, scores, tail):
    negative = frame["y"].to_numpy() == 0
    thresholds = {"pooled": upper_tail_threshold(scores[negative], tail)}
    for chunk in sorted(frame["chunk"].unique()):
        mask = negative & (frame["chunk"].to_numpy() == chunk)
        if mask.sum() >= 100:
            thresholds[chunk] = upper_tail_threshold(scores[mask], tail)
    return max(thresholds.values()), thresholds


def augment(frame, factors):
    pos = frame[(frame["y"] == 1) & frame["variant_group"].str.startswith("train:")]
    copies = [frame]
    for factor in factors:
        x = pos.copy()
        for col in ["n_obj", "n_obj_new", "ctx_obj_unseen_30m", "ctx_obj_unseen_1h",
                    "ctx_uuid_unseen_30m", "ctx_uuid_unseen_1h"]:
            if col in x:
                x[col] = np.ceil(x[col].astype(float) * factor)
        x["n_obj_new"] = np.minimum(x["n_obj_new"], x["n_obj"])
        x["frac_obj_new"] = x["n_obj_new"] / x["n_obj"].clip(lower=1)
        x["obj_dens"] = x["n_obj"] / x["n_req"].clip(lower=1)
        x["new_per_req"] = x["n_obj_new"] / x["n_req"].clip(lower=1)
        copies.append(x)
    return pd.concat(copies, ignore_index=True)


def metrics(frame, scores, threshold):
    y = frame["y"].to_numpy()
    hit = scores >= threshold
    return {"windows": len(frame), "positive_windows": int(y.sum()),
            "negative_windows": int((y == 0).sum()),
            "pr_auc": float(average_precision_score(y, scores)),
            "recall": float(hit[y == 1].mean()), "fpr": float(hit[y == 0].mean()),
            "threshold": threshold}


def load_development(pattern, protocol):
    # Filter file paths before opening CSVs: historical test is never loaded.
    files = [Path(p) for p in sorted(glob.glob(pattern))
             if Path(p).name[:5] <= protocol["selection_must_not_read_chunks_after"]]
    if not files:
        raise ValueError("no development feature files")
    df = pd.concat([pd.read_csv(p) for p in files], ignore_index=True)
    df = df[df["entity_type"] == "user"].reset_index(drop=True)
    df = ev.add_history_features(df)
    for col in ("scenario", "variant_group", "run_id"):
        df[col] = df[col].fillna("").astype(str)
    df["chunk"] = df["chunk_id"].str[:5]
    df["hour_block"] = (df["window_start"] // 3600).astype(int)
    df["y"] = ((df["label"] == "attack") & (df["scenario"] == "bola")).astype(int)
    return df, files


def complete_windows(df, runs_file):
    chunks = {}
    for line in Path(runs_file).read_text().splitlines():
        row = json.loads(line)
        if "chunk_id" in row:
            chunks.setdefault(row["chunk_id"], {}).update(row)
    allowed = {cid: c for cid, c in chunks.items() if c.get("status") == "valid"}
    start = df["chunk_id"].map({k: c["t_start"] for k, c in allowed.items()})
    end = df["chunk_id"].map({k: c["t_end"] for k, c in allowed.items()})
    return (df["window_start"] >= start) & (df["window_end"] <= end)


def fit(frame, cols, params, seed=0, shuffle=False):
    y = frame["y"].to_numpy()
    if shuffle:
        y = np.random.default_rng(1).permutation(y)
    model = XGBClassifier(**params, scale_pos_weight=(len(y) - y.sum()) / max(y.sum(), 1),
                          random_state=seed, eval_metric="aucpr", n_jobs=2)
    return model.fit(frame[cols], y)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--features", required=True)
    ap.add_argument("--events", required=True)
    ap.add_argument("--runs", default="tests/runs.jsonl")
    ap.add_argument("--protocol", default="docs/MODEL-DEVELOPMENT-PROTOCOL-2026-11-14.json")
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    if (args.out / "selection.json").exists():
        raise SystemExit("Use a new output directory to preserve previous experiments")
    protocol = json.loads(Path(args.protocol).read_text())
    params = json.loads(Path(protocol["fixed_xgboost_params_file"]).read_text())
    (args.out / "protocol.json").write_text(json.dumps(protocol, indent=2))
    df, paths = load_development(args.features, protocol)
    events, caches = load_events(args.events, protocol["selection_must_not_read_chunks_after"])
    df = add_object_context(df, events)
    fit_mask = df["chunk"].isin(protocol["fit_chunks"])
    entities = set(df.loc[fit_mask & (df["y"] == 1), "entity"])
    allowed = (df["label"] != "attack_idle") & ~((df["label"] == "attack") & (df["scenario"] != "bola"))
    allowed &= (df["y"] == 0) | df["variant_group"].str.startswith("train:")
    allowed &= df["hist_sec"] >= protocol["minimum_entity_history_seconds"]
    allowed &= df["entity"].isin(entities) & complete_windows(df, args.runs)
    d = df[allowed].copy()
    tr = d[d["chunk"].isin(protocol["fit_chunks"])]
    ca = d[d["chunk"].isin(protocol["calibration_chunks"])]
    va = d[d["chunk"].isin(protocol["selection_chunks"])]
    assert all(x["y"].nunique() == 2 for x in (tr, ca, va)), "each partition needs positives and negatives"
    assert not d.loc[d["y"] == 1, "variant_group"].str.startswith("holdout:").any()
    experiments, models, predictions = [], {}, {}
    for candidate in protocol["candidates"]:
        name = candidate["name"]
        a_cols = ev.V2_A + (CONTEXT_COLS if candidate["object_context"] else [])
        train = augment(tr, protocol["augmentation"]["fractions"]) if candidate["augmentation"] else tr
        r = {"name": name, "recipe": candidate, "metrics": {}, "calibration_thresholds": {}}
        models[name], predictions[name] = {}, {}
        for config, cols in (("A", a_cols), ("A+B", a_cols + ev.V2_B)):
            model = fit(train, cols, params, protocol["fit_seed"])
            cs = model.predict_proba(ca[cols])[:, 1]
            threshold, thresholds = calibrate(ca, cs, protocol["calibration_tail_probability"])
            vs = model.predict_proba(va[cols])[:, 1]
            r["metrics"][config] = metrics(va, vs, threshold)
            r["calibration_thresholds"][config] = thresholds
            models[name][config] = (model, cols, threshold)
            predictions[name][config] = vs
        ab = r["metrics"]["A+B"]
        r["feasible_on_development"] = ab["recall"] >= .8 and ab["fpr"] <= protocol["target_fpr"]
        experiments.append(r)
        print(name, json.dumps(r["metrics"]["A+B"]), "feasible", r["feasible_on_development"], flush=True)
    # Frozen ranking uses no unseen positives or historical-test predictions.
    best = max(experiments, key=lambda r: (r["feasible_on_development"], r["metrics"]["A+B"]["pr_auc"]))
    name = best["name"]
    best["development_ci_AB_minus_A"] = ev.block_bootstrap_diff(
        va, predictions[name]["A+B"], predictions[name]["A"], n=1000)
    model, cols, threshold = models[name]["A+B"]
    neg = fit(augment(tr, protocol["augmentation"]["fractions"]) if best["recipe"]["augmentation"] else tr,
              cols, params, shuffle=True)
    best["development_negative_control_pr_auc"] = float(average_precision_score(
        va["y"], neg.predict_proba(va[cols])[:, 1]))
    best["development_base_rate"] = float(va["y"].mean())
    provenance_paths = [Path(__file__), Path("ml/object_context.py"), Path(args.protocol),
                        Path(protocol["fixed_xgboost_params_file"])] + paths + caches
    provenance = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in provenance_paths}
    result = {"status": "EXPLORATORY_REQUIRES_INDEPENDENT_CONFIRMATION", "experiments": experiments,
              "selected": name, "params": params, "source_sha256": provenance,
              "partitions": {k: {"windows": len(x), "positive_windows": int(x["y"].sum()),
                                  "positive_runs": x.loc[x["y"] == 1, "run_id"].nunique(),
                                  "chunks": sorted(x["chunk"].unique())}
                             for k, x in (("fit", tr), ("calibration", ca), ("selection", va))},
              "confirmation_complete": False}
    (args.out / "selection.json").write_text(json.dumps(result, indent=2, default=int))
    joblib.dump({"model": model, "feature_cols": cols, "threshold": threshold, "scope": "same-user",
                 "format": "v2-object-context" if best["recipe"]["object_context"] else "v2",
                 "backend": "xgboost", "fpr_target": .01, "warmup_sec": 1800,
                 "recipe": best["recipe"], "params": params, "history": True,
                 "requires_object_context": best["recipe"]["object_context"],
                 "experimental": True, "confirmation_complete": False}, args.out / "candidate.joblib")
    lines = ["# Phát triển mô hình bằng dữ liệu trước test", "",
             "**Chưa phải kết quả nghiệm thu. Không đọc c0023–c0026; không dùng dương holdout để chọn cấu hình.**", "",
             "| Cấu hình | PR-AUC A | PR-AUC A+B | Recall A+B (burst) | FPR A+B | Đủ điều kiện trên development |",
             "|---|---:|---:|---:|---:|---|"]
    for r in experiments:
        ab = r["metrics"]["A+B"]
        lines.append(f"| {r['name']} | {r['metrics']['A']['pr_auc']:.4f} | {ab['pr_auc']:.4f} | "
                     f"{ab['recall']:.4f} | {ab['fpr']:.4f} | {r['feasible_on_development']} |")
    lines += ["", f"Chọn bằng validation: **{name}**.",
              f"CI development A+B − A: {best['development_ci_AB_minus_A']} (cùng tập đã dùng chọn, không phải xác nhận).",
              f"Đối chứng âm PR-AUC: {best['development_negative_control_pr_auc']:.4f}; base rate: {best['development_base_rate']:.4f}.",
              "", "Cần khóa cấu hình rồi kiểm trên dữ liệu mới, gồm cả biến thể chưa thấy, trước khi kết luận đạt.",
              "Augmentation chỉ xấp xỉ tập con đối tượng ở mức đặc trưng; không được mô tả là lưu lượng slow-drip thật."]
    (args.out / "development.md").write_text("\n".join(lines))
    print("SELECTED", name, flush=True)


if __name__ == "__main__":
    main()
