#!/usr/bin/env python3
"""Freeze all B directions and compare on post-freeze data without selection."""
import argparse
import json
from pathlib import Path
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

import ab_features as ab
import b_direction_features as feat
import develop_candidate as dev
import evaluate as ev
from evaluate_b_directions import A_SETS, B_SETS, logits

CODE = ["ml/b_direction_features.py", "ml/evaluate_b_directions.py", "ml/confirm_b_directions.py",
        "ml/ab_features.py", "ml/features_v2.py", "ml/object_context.py", "ml/develop_candidate.py",
        "ml/evaluate.py", "tests/phaseb_gate.py", "scripts/run_b_directions_confirmation.sh",
        "docs/B-DIRECTIONS-PROTOCOL-2026-11-14.json", "docs/AB-FEATURE-PROTOCOL-2026-11-14.json",
        "ml/b_http_controls.py"]


def verify(folder):
    manifest = json.loads((folder / "freeze.json").read_text())
    for filename, checksum in manifest["sha256"].items():
        if ab.sha256(filename) != checksum:
            raise ValueError("Changed after freeze: " + filename)
    return manifest


def freeze(folder):
    if (folder / "freeze.json").exists():
        raise ValueError("Preserve earlier freeze")
    result = json.loads((folder / "comparison.json").read_text())
    for filename, checksum in result["source_sha256"].items():
        if ab.sha256(filename) != checksum:
            raise ValueError("Development source changed: " + filename)
    manifest = {"frozen_at_epoch": time.time(), "role": "post_freeze_multi_method_comparison",
                "all_recipes_reported_no_winner_picked_on_confirmation": True,
                "CI": "unadjusted per-comparison 95%; exploratory method search, not familywise-confirmed significance",
                "no_refit_or_recalibration": True,
                "fresh_quality_gate": "Reject if >1% eligible positive windows have no HTTP; audit trace coverage",
                "sha256": {str(p): ab.sha256(p) for p in [folder / "comparison.json", folder / "all-methods.joblib",
                           folder.parent / "http-controls/controls.json", folder.parent / "http-controls/models.joblib"] + [Path(p) for p in CODE]}}
    (folder / "freeze.json").write_text(json.dumps(manifest, indent=2))
    print("FROZEN", folder / "freeze.json")


def evaluate(folder, path, out):
    manifest = verify(folder)
    if (out / "comparison.json").exists():
        raise ValueError("Preserve earlier comparison")
    frame = pd.read_csv(path)
    if frame.window_start.min() <= manifest["frozen_at_epoch"]:
        raise ValueError("Data predates model freeze")
    bundle = joblib.load(folder / "all-methods.joblib")
    for col in ("scenario", "variant_group", "run_id"):
        frame[col] = frame[col].astype("object").fillna("").astype(str)
    frame["y"] = ((frame.label == "attack") & (frame.scenario == "bola")).astype(int)
    keep = ((frame.entity.isin(bundle["metadata"]["cohort"])) & (frame.hist_sec >= 1800)
            & (frame.label != "attack_idle")
            & ~((frame.label == "attack") & (frame.scenario != "bola")))
    eligible = frame[keep]
    positive = eligible.y == 1
    missing = int((eligible.loc[positive, "qa_n_http"] == 0).sum())
    if missing / max(int(positive.sum()), 1) > .01:
        raise ValueError("Positive HTTP coverage failed; do not silently drop attacks")
    test = eligible[eligible.qa_n_http > 0].copy()
    test["hour_block"] = (test.window_start // 7200).astype(int)
    if test.y.nunique() != 2 or (test.y == 0).sum() < 100:
        raise ValueError("Insufficient confirmation classes")
    scores, results = {}, {}
    for name, obj in bundle["models"].items():
        if obj.get("kind") == "temporal_oof_logit_fusion":
            a = obj["A"]
            first = a["model"].predict_proba(test[a["feature_cols"]])[:, 1]
            second = obj["B_model"].predict_proba(test[obj["B_cols"]])[:, 1]
            scores[name] = obj["combiner"].predict_proba(np.column_stack([logits(first), logits(second)]))[:, 1]
        else:
            scores[name] = obj["model"].predict_proba(test[obj["feature_cols"]])[:, 1]
        threshold = bundle["thresholds"][name]
        results[name] = dev.metrics(test, scores[name], threshold)
        results[name]["ci_minus_A_strong"] = ev.block_bootstrap_diff(test, scores[name], scores["A_strong"], 1000) if "A_strong" in scores else None
        variants = {}
        for variant in sorted(test.loc[test.y == 1, "variant_group"].unique()):
            mask = (test.y == 1) & (test.variant_group == variant)
            variants[variant] = {"windows": int(mask.sum()), "runs": int(test.loc[mask, "run_id"].nunique()),
                                 "recall": float((scores[name][mask] >= threshold).mean())}
        results[name]["variants"] = variants
        unseen = (test.y == 1) & test.variant_group.str.startswith("holdout:")
        results[name]["unseen_recall"] = float((scores[name][unseen] >= threshold).mean()) if unseen.any() else None
    # Fill the baseline comparison too; all other recipes were scored after A_strong.
    results["A_base"]["ci_minus_A_strong"] = ev.block_bootstrap_diff(test, scores["A_base"], scores["A_strong"], 1000)
    nc = bundle["negative_control"]
    negative = float(average_precision_score(test.y, nc.predict_proba(test[A_SETS["A_strong"] + B_SETS["all"]])[:, 1]))
    # Score the separately declared HTTP provenance controls, using the same frozen thresholds.
    control_results = {}
    control_bundle = joblib.load(folder.parent / "http-controls/models.joblib")
    for name, obj in control_bundle["models"].items():
        values = obj["model"].predict_proba(test[obj["feature_cols"]])[:, 1]
        control_results[name] = dev.metrics(test, values, obj["threshold"])
        control_results[name]["ci_minus_A_strong"] = ev.block_bootstrap_diff(test, values, scores["A_strong"], 1000)
    output = {"role": "post_freeze_multi_method_comparison", "results": results,
              "HTTP_provenance_controls": control_results,
              "quality": {"positive_windows_without_HTTP": missing,
                          "mean_valid_trace_fraction": float(test.qa_valid_trace_fraction.mean())},
              "CI_requires_multiple_comparison_interpretation": True, "no_automatic_promotion": True,
              "base_rate": float(test.y.mean()), "negative_control_pr_auc": negative,
              "positive_runs": int(test.loc[test.y == 1, "run_id"].nunique()),
              "input_sha256": ab.sha256(path), "freeze_sha256": ab.sha256(folder / "freeze.json")}
    out.mkdir(parents=True, exist_ok=True)
    (out / "comparison.json").write_text(json.dumps(output, indent=2))
    predictions = test[["chunk_id", "entity", "window_start", "y", "run_id", "variant_group"]].copy()
    for name, values in scores.items():
        predictions[name] = values
    predictions.to_csv(out / "predictions.csv.gz", index=False)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["freeze", "verify", "evaluate"])
    parser.add_argument("--experiment-dir", type=Path, required=True)
    parser.add_argument("--features", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.command == "freeze":
        freeze(args.experiment_dir)
    elif args.command == "verify":
        verify(args.experiment_dir)
        print("FREEZE VERIFIED")
    else:
        if not args.features or not args.out:
            parser.error("evaluate requires --features and --out")
        evaluate(args.experiment_dir, args.features, args.out)
