#!/usr/bin/env python3
"""Freeze and independently evaluate the source-separated A/B experiment."""
import argparse
import json
from pathlib import Path
import time

import joblib
from sklearn.metrics import average_precision_score

import ab_features as ab
import evaluate_ab as experiment
import develop_candidate as dev
import evaluate as ev


CODE = ["ml/ab_features.py", "ml/evaluate_ab.py", "ml/confirm_ab.py", "ml/features_v2.py",
        "ml/develop_candidate.py", "ml/evaluate.py", "tests/phaseb_gate.py",
        "tests/collect_chunked.py", "tests/crapi_bola.sh", "tests/crapi_run_campaign.sh",
        "tests/lib/crapi_common.sh", "tests/candidate_confirmation_workload.sh",
        "scripts/run_ab_confirmation.sh", "docs/AB-FEATURE-PROTOCOL-2026-11-14.json",
        "docs/candidate-confirmation-split-2026-11-14.json", "policy/variant-split.yaml"]


def verify(folder):
    manifest = json.loads((folder / "ab-freeze.json").read_text())
    for filename, digest in manifest["sha256"].items():
        if ab.sha256(filename) != digest:
            raise ValueError("Changed after freeze: " + filename)
    return manifest


def freeze(folder):
    if (folder / "ab-freeze.json").exists():
        raise ValueError("Freeze already exists; preserve this experiment")
    result = json.loads((folder / "ab-development.json").read_text())
    for filename, digest in result["source_sha256"].items():
        if ab.sha256(filename) != digest:
            raise ValueError("Development source changed: " + filename)
    artifacts = [folder / scope / name for scope in ("same-user", "user")
                 for name in ("experiment.joblib", "primary_candidate.joblib")]
    manifest = {"frozen_at_epoch": time.time(), "primary_scope": "same-user",
                "primary_recipe": result["primary_AB_recipe"],
                "historical_test_is_not_confirmation": True,
                "no_refit_no_recalibration": True,
                "confirmation_data": "Same fixed future campaign as object-context candidate; report both experiments",
                "CI": "95% per comparison, unadjusted; never choose a winner across experiments after confirmation",
                "sha256": {str(p): ab.sha256(p) for p in artifacts + [folder / "ab-development.json"] + [Path(p) for p in CODE]}}
    (folder / "ab-freeze.json").write_text(json.dumps(manifest, indent=2))
    print("FROZEN", folder / "ab-freeze.json", flush=True)


def evaluate(folder, pattern, out):
    manifest = verify(folder)
    if (out / "confirmation.json").exists():
        raise ValueError("Confirmation already exists; preserve it")
    frame, paths = experiment.load_tables(pattern, "c9999")
    if frame["window_start"].min() <= manifest["frozen_at_epoch"]:
        raise ValueError("Confirmation must be collected after model freeze")
    results = {}
    for scope in ("same-user", "user"):
        bundle = joblib.load(folder / scope / "experiment.joblib")
        protocol = bundle["metadata"]["protocol"]
        keep = ((frame["label"] != "attack_idle") & (frame["hist_sec"] >= protocol["minimum_history_seconds"])
                & ~((frame["label"] == "attack") & (frame["scenario"] != "bola")))
        if scope == "same-user":
            keep &= frame["entity"].isin(bundle["metadata"]["cohort"])
        eligible = frame[keep]
        positives = eligible["y"] == 1
        missing = int((eligible.loc[positives, "qa_n_http"] == 0).sum())
        quality = {"positive_without_http": missing, "positive_windows_before_filter": int(positives.sum())}
        if missing / max(int(positives.sum()), 1) > .01:
            results[scope] = {"status": "BLOCKED_HTTP_COVERAGE", "quality": quality}
            continue
        test = eligible[eligible["qa_n_http"] > 0].copy()
        test["hour_block"] = (test["window_start"] // protocol["negative_bootstrap_block_seconds"]).astype(int)
        if test["y"].nunique() != 2 or (test["y"] == 0).sum() < 100:
            results[scope] = {"status": "BLOCKED_INSUFFICIENT_CLASSES", "quality": quality}
            continue
        scores, metrics = {}, {}
        for name, obj in bundle["configs"].items():
            scores[name] = obj["model"].predict_proba(test[obj["feature_cols"]])[:, 1]
            metrics[name] = dev.metrics(test, scores[name], obj["threshold"])
            metrics[name]["known_identity_cloud_subset"] = experiment.known_coverage_metrics(test, scores[name], obj["threshold"])
            if name != "A":
                metrics[name]["ci_pr_auc_minus_A"] = ev.block_bootstrap_diff(test, scores[name], scores["A"], 1000)
        primary = manifest["primary_recipe"]
        primary_model = bundle["configs"][primary]
        variants = {}
        for variant in sorted(test.loc[test["y"] == 1, "variant_group"].unique()):
            positive_mask = (test["y"] == 1) & (test["variant_group"] == variant)
            variants[variant] = {"positive_windows": int(positive_mask.sum()),
                                 "positive_runs": int(test.loc[positive_mask, "run_id"].nunique()),
                                 "recall": float((scores[primary][positive_mask] >= primary_model["threshold"]).mean())}
        unseen = (test["y"] == 1) & test["variant_group"].str.startswith("holdout:")
        unseen_recall = float((scores[primary][unseen] >= primary_model["threshold"]).mean()) if unseen.any() else None
        baseline_scores = {"n_obj": test["n_obj"].to_numpy(float),
                           "n_obj_new": test["n_obj_new"].to_numpy(float),
                           "object_density": (test["n_obj"] / test["n_req"].clip(lower=1)).to_numpy(float),
                           "pdp_deny_rate": test["b_pdp_deny_rate"].fillna(-1).to_numpy(float)}
        baselines = {}
        for name, values in baseline_scores.items():
            r = dev.metrics(test, values, bundle["baselines"][name]["threshold"])
            r["ci_primary_AB_minus_baseline"] = ev.block_bootstrap_diff(test, scores[primary], values, 1000)
            baselines[name] = r
        ci = metrics[primary]["ci_pr_auc_minus_A"]
        gates = {"recall_80": metrics[primary]["recall"] >= .8,
                 "fpr_1": metrics[primary]["fpr"] <= .01,
                 "AB_exceeds_A": bool(ci and ci[0] > 0),
                 "AB_exceeds_all_baselines": all(r["ci_primary_AB_minus_baseline"] and
                     r["ci_primary_AB_minus_baseline"][0] > 0 for r in baselines.values()),
                 "unseen_recall_70": unseen_recall is not None and unseen_recall >= .7}
        nc = bundle["negative_control"]
        results[scope] = {"status": "EVALUATED", "quality": quality, "metrics": metrics,
                          "baseline_metrics": baselines, "variant_metrics": variants,
                          "unseen_recall": unseen_recall, "gates": gates,
                          "detection_and_ablation_gates_pass": all(gates.values()),
                          "negative_control_pr_auc": float(average_precision_score(test["y"], nc["model"].predict_proba(test[nc["feature_cols"]])[:, 1])),
                          "base_rate": float(test["y"].mean()),
                          "positive_runs": int(test.loc[test["y"] == 1, "run_id"].nunique())}
        predictions = test[["chunk_id", "entity", "window_start", "window_end", "y", "variant_group", "run_id"]].copy()
        for name, values in scores.items():
            predictions[name] = values
        out.mkdir(parents=True, exist_ok=True)
        predictions.to_csv(out / (scope + "-predictions.csv.gz"), index=False)
    result = {"role": "independent_post_freeze_confirmation", "primary_scope": "same-user",
              "scopes": results, "freeze_sha256": ab.sha256(folder / "ab-freeze.json"),
              "inputs_sha256": {str(p): ab.sha256(p) for p in paths},
              "negative_control_requires_interpretation": True, "no_automatic_promotion": True}
    out.mkdir(parents=True, exist_ok=True)
    (out / "confirmation.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["freeze", "verify", "evaluate"])
    parser.add_argument("--experiment-dir", required=True, type=Path)
    parser.add_argument("--features")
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
