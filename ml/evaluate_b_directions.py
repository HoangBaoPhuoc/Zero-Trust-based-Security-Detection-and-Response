#!/usr/bin/env python3
"""Compare all preregistered B directions without changing frozen experiments."""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score

import ab_features as ab
import b_direction_features as features
import develop_candidate as dev
import evaluate as ev
from object_context import CONTEXT_A

A_SETS = {"A_base": ab.A_COLS, "A_strong": ab.A_COLS + [c for c in CONTEXT_A if not c.startswith("ctx_frac_")]}
B_SETS = {"reference": ab.B_CORE + ab.B_CONTEXT,
          "request_graph": features.REQUEST_B,
          "workload_object": features.INTERACTION_B,
          "all": ab.B_CORE + ab.B_CONTEXT + features.REQUEST_B + features.INTERACTION_B}


def logits(scores):
    clipped = np.clip(scores, 1e-6, 1 - 1e-6)
    return np.log(clipped / (1 - clipped))


def oof_splits(frame, suite):
    for fold in suite["OOF_folds"]:
        train = frame[frame["chunk"] <= fold["fit_through"]]
        held = frame[frame["chunk"].isin(fold["predict"])]
        if any(x["y"].nunique() != 2 for x in (train, held)):
            raise ValueError("OOF fold lacks a class")
        yield train, held


def metrics_and_ci(frame, scores, threshold, base_scores, strong_scores):
    result = dev.metrics(frame, scores, threshold)
    result["ci_minus_A_base"] = ev.block_bootstrap_diff(frame, scores, base_scores, 1000)
    result["ci_minus_A_strong"] = ev.block_bootstrap_diff(frame, scores, strong_scores, 1000)
    result["passes_recall_fpr"] = result["recall"] >= .8 and result["fpr"] <= .01
    return result


def run(args):
    if (args.out / "comparison.json").exists():
        raise ValueError("Preserve previous experiments")
    args.out.mkdir(parents=True, exist_ok=True)
    suite = json.loads(Path(args.protocol).read_text())
    protocol = json.loads(Path(suite["parent_protocol"]).read_text())
    params = json.loads(Path(protocol["hyperparameters_file"]).read_text())
    frame = pd.read_csv(args.features)
    if (frame["chunk_id"].str[:5] > suite["max_chunk"]).any():
        raise ValueError("Refuse a table containing historical test chunks")
    for col in ("run_id", "scenario", "variant_group"):
        frame[col] = frame[col].astype("object").fillna("").astype(str)
    frame["chunk"] = frame["chunk_id"].str[:5]
    frame["y"] = ((frame["label"] == "attack") & (frame["scenario"] == "bola")).astype(int)
    cohort = sorted(set(frame.loc[frame["chunk"].isin(protocol["fit_chunks"]) & (frame["y"] == 1)
                                  & frame["variant_group"].str.startswith("train:"), "entity"]))
    keep = (frame["entity"].isin(cohort) & (frame["hist_sec"] >= 1800) & (frame["qa_n_http"] > 0)
            & (frame["label"] != "attack_idle") & ~((frame["label"] == "attack") & (frame["scenario"] != "bola")))
    keep &= (frame["y"] == 0) | frame["variant_group"].str.startswith("train:")
    d = frame[keep].copy()
    d["hour_block"] = (d["window_start"] // 7200).astype(int)
    tr, ca, va = [d[d["chunk"].isin(protocol[k])] for k in ("fit_chunks", "calibration_chunks", "selection_chunks")]
    if any(x["y"].nunique() != 2 for x in (tr, ca, va)):
        raise ValueError("Each partition needs positives and negatives")
    models, thresholds, scores, calibration_scores = {}, {}, {}, {}
    for name, cols in A_SETS.items():
        models[name] = {"model": dev.fit(tr, cols, params), "feature_cols": cols}
        calibration_scores[name] = models[name]["model"].predict_proba(ca[cols])[:, 1]
        scores[name] = models[name]["model"].predict_proba(va[cols])[:, 1]
    # All direct concatenation trials are fixed in the protocol, not selected by scores.
    for a, a_cols in A_SETS.items():
        for b, b_cols in B_SETS.items():
            name, cols = a + "+B_" + b, a_cols + b_cols
            models[name] = {"model": dev.fit(tr, cols, params), "feature_cols": cols}
            calibration_scores[name] = models[name]["model"].predict_proba(ca[cols])[:, 1]
            scores[name] = models[name]["model"].predict_proba(va[cols])[:, 1]
    # Independent temporal OOF folds train the combiner; calibration and selection are untouched.
    oof, labels = {name: [] for name in A_SETS}, []
    for train, held in oof_splits(tr, suite):
        b_model = dev.fit(train, B_SETS["all"], params)
        b_score = logits(b_model.predict_proba(held[B_SETS["all"]])[:, 1])
        for a, cols in A_SETS.items():
            a_model = dev.fit(train, cols, params)
            a_score = logits(a_model.predict_proba(held[cols])[:, 1])
            oof[a].append(np.column_stack([a_score, b_score]))
        labels.append(held["y"].to_numpy())
    b_model = dev.fit(tr, B_SETS["all"], params)
    b_cal = logits(b_model.predict_proba(ca[B_SETS["all"]])[:, 1])
    b_val = logits(b_model.predict_proba(va[B_SETS["all"]])[:, 1])
    for a in A_SETS:
        model = LogisticRegression(C=1, class_weight="balanced", random_state=0).fit(np.concatenate(oof[a]), np.concatenate(labels))
        name = a + "+B_late_fusion"
        calibration_scores[name] = model.predict_proba(np.column_stack([logits(calibration_scores[a]), b_cal]))[:, 1]
        scores[name] = model.predict_proba(np.column_stack([logits(scores[a]), b_val]))[:, 1]
        models[name] = {"combiner": model, "A": models[a], "B_model": b_model, "B_cols": B_SETS["all"], "kind": "temporal_oof_logit_fusion"}
    results = {}
    for name in scores:
        threshold, calibration = dev.calibrate(ca, calibration_scores[name], .005)
        thresholds[name] = threshold
        results[name] = metrics_and_ci(va, scores[name], threshold, scores["A_base"], scores["A_strong"])
        results[name]["calibration_thresholds"] = calibration
        positive = va["y"].to_numpy() == 1
        hit, base_hit = scores[name] >= threshold, scores["A_strong"] >= dev.calibrate(ca, calibration_scores["A_strong"], .005)[0]
        results[name]["versus_strong_at_fixed_threshold"] = {
            "missed_positive_rescued": int((positive & ~base_hit & hit).sum()),
            "detected_positive_lost": int((positive & base_hit & ~hit).sum()),
            "false_positive_removed": int((~positive & base_hit & ~hit).sum()),
            "new_false_positive": int((~positive & ~base_hit & hit).sum())}
        print(name, json.dumps(results[name]), flush=True)
    nc = dev.fit(tr, A_SETS["A_strong"] + B_SETS["all"], params, shuffle=True)
    nc_pr = float(average_precision_score(va["y"], nc.predict_proba(va[A_SETS["A_strong"] + B_SETS["all"]])[:, 1]))
    ranked = sorted(results, key=lambda name: (results[name]["passes_recall_fpr"], results[name]["pr_auc"], -results[name]["fpr"]), reverse=True)
    output = {"role": "exploratory_all_methods_comparison_not_confirmation", "cohort": cohort,
              "suite_protocol": suite, "parent_protocol": protocol, "params": params,
              "partitions": {k: {"windows": len(x), "positive_windows": int(x["y"].sum()), "positive_runs": int(x.loc[x["y"] == 1, "run_id"].nunique())}
                             for k, x in (("fit", tr), ("calibration", ca), ("selection", va))},
              "results": results, "development_ranking": ranked, "negative_control_pr_auc": nc_pr,
              "base_rate": float(va["y"].mean()),
              "B_feature_audit": {c: {"fit_unique": int(tr[c].nunique()), "selection_missing": float(va[c].isna().mean())}
                                  for c in features.REQUEST_B + features.INTERACTION_B},
              "source_sha256": {str(p): ab.sha256(p) for p in [args.features, Path(args.protocol), Path(__file__),
                                  Path("ml/b_direction_features.py"), Path(suite["parent_protocol"])]}}
    joblib.dump({"models": models, "thresholds": thresholds, "negative_control": nc,
                 "metadata": {"cohort": cohort, "protocol": protocol, "suite": suite}}, args.out / "all-methods.joblib")
    prediction = va[["chunk_id", "entity", "window_start", "window_end", "y", "run_id", "variant_group"]].copy()
    for name, values in scores.items():
        prediction[name] = values
    prediction.to_csv(args.out / "selection-predictions.csv.gz", index=False)
    (args.out / "comparison.json").write_text(json.dumps(output, indent=2))
    lines = ["# So sánh các hướng B — development, chưa xác nhận độc lập", "",
             "| Cấu hình | PR-AUC | Recall | FPR | CI ΔPR-AUC so với A mạnh |", "|---|---:|---:|---:|---|"]
    for name in ranked:
        r = results[name]
        lines.append(f"| {name} | {r['pr_auc']:.4f} | {r['recall']:.4f} | {r['fpr']:.4f} | {r['ci_minus_A_strong']} |")
    lines += ["", "Tất cả trial được báo; CI chưa hiệu chỉnh nhiều phép thử. Xếp hạng trên development không là bằng chứng xác nhận.",
              f"Đối chứng âm PR-AUC={nc_pr:.4f}; base rate={output['base_rate']:.4f}."]
    (args.out / "comparison.md").write_text("\n".join(lines))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--protocol", default="docs/B-DIRECTIONS-PROTOCOL-2026-11-14.json")
    run(parser.parse_args())
