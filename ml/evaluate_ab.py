#!/usr/bin/env python3
"""Evaluate the preregistered source-separated A/B experiment on development only."""
import argparse
import glob
import json
from pathlib import Path
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

import ab_features as ab
import develop_candidate as dev
import evaluate as ev


CONFIGS = {
    "A": ab.A_COLS,
    "A+B_core": ab.A_COLS + ab.B_CORE,
    "A+B_context": ab.A_COLS + ab.B_CORE + ab.B_CONTEXT,
    "A+B_context_without_cloud": ab.A_COLS + [c for c in ab.B_CORE + ab.B_CONTEXT if "cloud" not in c],
}


def load_tables(pattern, max_chunk):
    paths = [Path(p) for p in sorted(glob.glob(pattern)) if Path(p).name[:5] <= max_chunk]
    if not paths:
        raise ValueError("No source-separated feature tables")
    frame = pd.concat([pd.read_csv(p) for p in paths], ignore_index=True)
    for col in ("scenario", "variant_group", "run_id"):
        frame[col] = frame[col].astype("object").fillna("").astype(str)
    frame["chunk"] = frame["chunk_id"].str[:5]
    frame["y"] = ((frame["label"] == "attack") & (frame["scenario"] == "bola")).astype(int)
    return frame, paths


def known_coverage_metrics(frame, scores, threshold):
    mask = (frame["qa_principal_coverage"] >= .9) & (frame["qa_cloud_coverage"] >= .9)
    if frame.loc[mask, "y"].nunique() != 2:
        return {"windows": int(mask.sum()), "note": "insufficient positive/negative samples"}
    return dev.metrics(frame[mask], scores[mask], threshold)


def run_scope(frame, scope, protocol, params, output):
    fit_actor = ((frame["chunk"].isin(protocol["fit_chunks"])) & (frame["y"] == 1)
                 & frame["variant_group"].str.startswith("train:"))
    cohort = sorted(set(frame.loc[fit_actor, "entity"]))
    mask = ((frame["label"] != "attack_idle") & (frame["hist_sec"] >= protocol["minimum_history_seconds"])
            & ~((frame["label"] == "attack") & (frame["scenario"] != "bola")))
    if scope == "same-user":
        mask &= frame["entity"].isin(cohort)
    eligible = frame[mask]
    positive = eligible["y"] == 1
    missing_positive = int((eligible.loc[positive, "qa_n_http"] == 0).sum())
    missing_fraction = missing_positive / max(int(positive.sum()), 1)
    quality = {"eligible_windows": len(eligible), "positive_without_http": missing_positive,
               "positive_without_http_fraction": missing_fraction,
               "no_http_by_label": eligible[eligible["qa_n_http"] == 0]["label"].value_counts().to_dict()}
    if missing_fraction > .01:
        return {"status": "BLOCKED_HTTP_COVERAGE", "quality": quality}
    d = eligible[(eligible["qa_n_http"] > 0) & ((eligible["y"] == 0) | eligible["variant_group"].str.startswith("train:"))].copy()
    # Keep neighboring windows together for at least the longest B context (2h).
    d["hour_block"] = (d["window_start"] // protocol["negative_bootstrap_block_seconds"]).astype(int)
    tr, ca, va = [d[d["chunk"].isin(protocol[key])] for key in ("fit_chunks", "calibration_chunks", "selection_chunks")]
    if any(x["y"].nunique() != 2 for x in (tr, ca, va)):
        return {"status": "BLOCKED_INSUFFICIENT_CLASSES", "quality": quality}
    assert not d.loc[d["y"] == 1, "variant_group"].str.startswith("holdout:").any()
    output.mkdir(parents=True, exist_ok=True)
    models, predictions, results = {}, {}, {}
    for name, cols in CONFIGS.items():
        model = dev.fit(tr, cols, params, protocol["fit_seed"])
        cs = model.predict_proba(ca[cols])[:, 1]
        threshold, thresholds = dev.calibrate(ca, cs, protocol["calibration_tail_probability"])
        scores = model.predict_proba(va[cols])[:, 1]
        predictions[name] = scores
        models[name] = {"model": model, "feature_cols": cols, "threshold": threshold}
        results[name] = dev.metrics(va, scores, threshold)
        results[name]["calibration_thresholds"] = thresholds
        results[name]["known_identity_cloud_subset"] = known_coverage_metrics(va, scores, threshold)
        results[name]["feature_importance_gain"] = dict(sorted(
            zip(cols, map(float, model.feature_importances_)), key=lambda item: -item[1]))
        results[name]["negative_labels"] = {
            label: {"windows": int(mask.sum()), "fpr": float((scores[mask] >= threshold).mean())}
            for label in ("benign", "benign_noise")
            if (mask := ((va["y"] == 0) & (va["label"] == label))).any()}
        if name != "A":
            results[name]["ci_pr_auc_minus_A"] = ev.block_bootstrap_diff(va, scores, predictions["A"], 1000)
        print(scope, name, json.dumps({k: results[name][k] for k in ("pr_auc", "recall", "fpr")}), flush=True)
    baselines = {}
    for name, calc in {
        "n_obj": lambda x: x["n_obj"].to_numpy(float),
        "n_obj_new": lambda x: x["n_obj_new"].to_numpy(float),
        "object_density": lambda x: (x["n_obj"] / x["n_req"].clip(lower=1)).to_numpy(float),
        "pdp_deny_rate": lambda x: x["b_pdp_deny_rate"].fillna(-1).to_numpy(float),
    }.items():
        threshold, _ = dev.calibrate(ca, calc(ca), protocol["calibration_tail_probability"])
        scores = calc(va)
        r = dev.metrics(va, scores, threshold)
        r["ci_primary_AB_minus_baseline"] = ev.block_bootstrap_diff(
            va, predictions[protocol["primary_AB_recipe"]], scores, 1000)
        baselines[name] = r
    primary = protocol["primary_AB_recipe"]
    cols = CONFIGS[primary]
    negative = dev.fit(tr, cols, params, shuffle=True)
    nc = float(average_precision_score(va["y"], negative.predict_proba(va[cols])[:, 1]))
    primary_metrics = results[primary]
    ci = primary_metrics["ci_pr_auc_minus_A"]
    gates = {"recall_at_least_80": primary_metrics["recall"] >= .8,
             "FPR_at_most_1": primary_metrics["fpr"] <= .01,
             "AB_exceeds_A_CI_positive": bool(ci and ci[0] > 0),
             "AB_exceeds_all_baselines": all(r["ci_primary_AB_minus_baseline"] and
                r["ci_primary_AB_minus_baseline"][0] > 0 for r in baselines.values())}
    audit = {col: {"unique_fit": int(tr[col].nunique()), "missing_fit": float(tr[col].isna().mean()),
                   "zero_fraction_fit": float((tr[col] == 0).mean()),
                   "unique_selection": int(va[col].nunique())}
             for col in ab.B_CORE + ab.B_CONTEXT}
    provenance = {"recipe": "source-separated-ab-v1", "experimental": True,
                  "confirmation_complete": False, "scope": scope, "params": params,
                  "protocol": protocol, "cohort": cohort, "frozen_at_epoch": time.time()}
    joblib.dump({"configs": models, "negative_control": {"model": negative, "feature_cols": cols},
                 "baselines": {name: {"threshold": r["threshold"]} for name, r in baselines.items()},
                 "metadata": provenance}, output / "experiment.joblib")
    joblib.dump({**models[primary], **provenance, "format": "source-separated-ab-v1",
                 "requires_source_separated_features": True}, output / "primary_candidate.joblib")
    pred = va[["chunk_id", "entity", "window_start", "window_end", "y", "label", "variant_group", "run_id"]].copy()
    for name, scores in predictions.items():
        pred[name] = scores
    pred.to_csv(output / "selection_predictions.csv.gz", index=False)
    return {"status": "EXPLORATORY_ONLY", "quality": quality, "results": results,
            "baselines": baselines, "gates": gates, "development_numeric_gates_pass": all(gates.values()),
            "negative_control_pr_auc": nc, "selection_base_rate": float(va["y"].mean()),
            "feature_audit": audit,
            "partitions": {name: {"windows": len(x), "positive_windows": int(x["y"].sum()),
                                    "positive_runs": int(x.loc[x["y"] == 1, "run_id"].nunique())}
                           for name, x in (("fit", tr), ("calibration", ca), ("selection", va))}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", required=True)
    parser.add_argument("--protocol", default="docs/AB-FEATURE-PROTOCOL-2026-11-14.json")
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if (args.out / "ab-development.json").exists():
        raise SystemExit("Use a new output directory; preserve the previous experiment")
    protocol = json.loads(Path(args.protocol).read_text())
    params = json.loads(Path(protocol["hyperparameters_file"]).read_text())
    df, paths = load_tables(args.features, protocol["max_development_chunk"])
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "protocol.json").write_text(json.dumps(protocol, indent=2))
    result = {"role": "exploratory_source_separated_development", "confirmation_complete": False,
              "primary_AB_recipe": protocol["primary_AB_recipe"], "protocol": protocol, "scopes": {}}
    for scope in ("same-user", "user"):
        result["scopes"][scope] = run_scope(df, scope, protocol, params, args.out / scope)
    sources = paths + [Path(__file__), Path("ml/ab_features.py"), Path("ml/features_v2.py"),
                       Path("ml/develop_candidate.py"), Path("ml/evaluate.py"),
                       Path("tests/runs.jsonl"), Path("tests/phaseb_gate.py"),
                       Path(args.protocol), Path(protocol["hyperparameters_file"])]
    result["source_sha256"] = {str(p): ab.sha256(p) for p in sources}
    (args.out / "ab-development.json").write_text(json.dumps(result, indent=2))
    lines = ["# Ablation A/B tách nguồn — development", "",
             "Không dùng dương holdout để fit/chọn; chưa phải xác nhận độc lập. Primary A+B_context được chốt trước kết quả.", ""]
    for scope, r in result["scopes"].items():
        lines += [f"## {scope}", ""]
        if "results" not in r:
            lines += [r["status"], str(r["quality"]), ""]
            continue
        lines += ["| Cấu hình | PR-AUC | Recall burst | FPR | CI ΔPR-AUC so với A |",
                  "|---|---:|---:|---:|---|"]
        for name, m in r["results"].items():
            lines.append(f"| {name} | {m['pr_auc']:.4f} | {m['recall']:.4f} | {m['fpr']:.4f} | {m.get('ci_pr_auc_minus_A', '')} |")
        lines += ["", f"Gates development: {r['gates']}",
                  f"Đối chứng âm PR-AUC {r['negative_control_pr_auc']:.4f}; base rate {r['selection_base_rate']:.4f}.",
                  "", "Các cột QA không vào mô hình; xem known_identity_cloud_subset và feature_audit trong JSON.", ""]
    (args.out / "ab-development.md").write_text("\n".join(lines))
    print("\n".join(lines), flush=True)


if __name__ == "__main__":
    main()
