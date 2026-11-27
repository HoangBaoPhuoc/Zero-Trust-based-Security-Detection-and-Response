#!/usr/bin/env python3
"""Freeze development models, then evaluate only data collected after freezing."""
import argparse
import glob
import hashlib
import json
from pathlib import Path
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

import evaluate as ev
import develop_candidate as dev
from object_context import add_object_context, load_events


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def freeze(args):
    folder = Path(args.candidate_dir)
    manifest_path = folder / "confirmation-freeze.json"
    if manifest_path.exists():
        raise SystemExit("Freeze already exists; do not redefine a confirmation experiment")
    result = json.loads((folder / "selection.json").read_text())
    for path, checksum in result["source_sha256"].items():
        assert digest(path) == checksum, f"Development input changed: {path}"
    protocol = json.loads((folder / "protocol.json").read_text())
    selected = next(r for r in result["experiments"] if r["name"] == result["selected"])
    df, _ = dev.load_development(args.features, protocol)
    events, _ = load_events(args.events, protocol["selection_must_not_read_chunks_after"])
    df = add_object_context(df, events)
    fit_mask = df["chunk"].isin(protocol["fit_chunks"])
    entities = sorted(set(df.loc[fit_mask & (df["y"] == 1), "entity"]))
    keep = ((df["label"] != "attack_idle") & df["entity"].isin(entities)
            & ~((df["label"] == "attack") & (df["scenario"] != "bola")))
    keep &= (df["y"] == 0) | df["variant_group"].str.startswith("train:")
    keep &= (df["hist_sec"] >= 1800) & dev.complete_windows(df, args.runs)
    d = df[keep]
    tr = d[d["chunk"].isin(protocol["fit_chunks"])]
    ca = d[d["chunk"].isin(protocol["calibration_chunks"])]
    va = d[d["chunk"].isin(protocol["selection_chunks"])]
    cols = ev.V2_A + (dev.CONTEXT_COLS if selected["recipe"]["object_context"] else [])
    train = dev.augment(tr, protocol["augmentation"]["fractions"]) if selected["recipe"]["augmentation"] else tr
    model = dev.fit(train, cols, result["params"])
    threshold, _ = dev.calibrate(ca, model.predict_proba(ca[cols])[:, 1], protocol["calibration_tail_probability"])
    check = dev.metrics(va, model.predict_proba(va[cols])[:, 1], threshold)
    assert abs(check["pr_auc"] - selected["metrics"]["A"]["pr_auc"]) < 1e-8
    negative = dev.fit(train, cols + ev.V2_B, result["params"], shuffle=True)
    comparators = {"A": {"model": model, "feature_cols": cols, "threshold": threshold},
                   "negative_control": {"model": negative, "feature_cols": cols + ev.V2_B}}
    baselines = {}
    for col in ev.V2_BASELINES:
        thr, _ = dev.calibrate(ca, ca[col].to_numpy(dtype=float), protocol["calibration_tail_probability"])
        baselines[col] = thr
    joblib.dump(comparators, folder / "comparators.joblib")
    manifest = {
        "frozen_at_epoch": time.time(), "candidate_sha256": digest(folder / "candidate.joblib"),
        "comparators_sha256": digest(folder / "comparators.joblib"),
        "development_protocol_sha256": digest(folder / "protocol.json"),
        "code_sha256": {p: digest(p) for p in ("ml/confirm_candidate.py", "ml/develop_candidate.py",
                         "ml/object_context.py", "ml/features_v2.py", "ml/evaluate.py",
                         "ml/xuser_extract.py", "tests/phaseb_gate.py", "tests/collect_chunked.py",
                         "tests/crapi_bola.sh", "tests/crapi_run_campaign.sh", "tests/lib/crapi_common.sh",
                         "tests/candidate_confirmation_workload.sh", "scripts/run_candidate_confirmation.sh",
                         "docs/candidate-confirmation-split-2026-11-14.json",
                         "policy/variant-split.yaml", "k8s/crapi/istio-policies.yaml", "k8s/crapi/opa.yaml")},
        "cohort": entities, "baseline_thresholds": baselines,
        "training_positive_variants": sorted(tr.loc[tr["y"] == 1, "variant_group"].unique()),
        "no_refit_or_threshold_adjustment_on_confirmation": True,
        "historical_test_not_a_confirmation_set": True,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print("FROZEN", manifest_path, flush=True)


def evaluate(args):
    folder, out = Path(args.candidate_dir), Path(args.out)
    if (out / "confirmation.json").exists():
        raise SystemExit("Confirmation result exists; preserve it rather than overwriting")
    frozen = json.loads((folder / "confirmation-freeze.json").read_text())
    assert digest(folder / "candidate.joblib") == frozen["candidate_sha256"]
    assert digest(folder / "comparators.joblib") == frozen["comparators_sha256"]
    for path, checksum in frozen["code_sha256"].items():
        assert digest(path) == checksum, f"Code changed after freeze: {path}"
    files = sorted(glob.glob(args.features))
    if not files:
        raise SystemExit("No confirmation features")
    df = pd.concat([pd.read_csv(path) for path in files], ignore_index=True)
    # Refuse historical data before inspecting labels or evaluating a score.
    if df["window_start"].min() <= frozen["frozen_at_epoch"]:
        raise SystemExit("Not an independent confirmation: data predates model freeze")
    df = df[df["entity_type"] == "user"].reset_index(drop=True)
    df = ev.add_history_features(df)
    for col in ("scenario", "variant_group", "run_id"):
        df[col] = df[col].astype("object").fillna("").astype(str)
    df["chunk"] = df["chunk_id"].str[:5]
    df["hour_block"] = (df["window_start"] // 3600).astype(int)
    df["y"] = ((df["label"] == "attack") & (df["scenario"] == "bola")).astype(int)
    events, _ = load_events(args.events, "c9999")
    df = add_object_context(df, events)
    keep = (df["entity"].isin(frozen["cohort"]) & (df["hist_sec"] >= 1800)
            & (df["label"] != "attack_idle")
            & ~((df["label"] == "attack") & (df["scenario"] != "bola")))
    keep &= dev.complete_windows(df, args.runs)
    test = df[keep].copy()
    if test["y"].nunique() != 2 or (test["y"] == 0).sum() < 100:
        raise SystemExit("Insufficient independent positive/negative confirmation windows")
    bundle = joblib.load(folder / "candidate.joblib")
    comparators = joblib.load(folder / "comparators.joblib")
    scores, results = {}, {}
    for name, obj in (("A+B", bundle), ("A", comparators["A"])):
        scores[name] = obj["model"].predict_proba(test[obj["feature_cols"]])[:, 1]
        results[name] = dev.metrics(test, scores[name], obj["threshold"])
    nc = comparators["negative_control"]
    negative_pr = float(average_precision_score(test["y"], nc["model"].predict_proba(test[nc["feature_cols"]])[:, 1]))
    baseline_results = {}
    ci_baselines = {}
    for col, threshold in frozen["baseline_thresholds"].items():
        s = test[col].to_numpy(dtype=float)
        baseline_results[col] = dev.metrics(test, s, threshold)
        ci_baselines[col] = ev.block_bootstrap_diff(test, scores["A+B"], s, 1000)
    unseen = (test["y"] == 1) & test["variant_group"].str.startswith("holdout:")
    unseen_recall = float((scores["A+B"] >= bundle["threshold"])[unseen].mean()) if unseen.any() else None
    ci = ev.block_bootstrap_diff(test, scores["A+B"], scores["A"], 1000)
    gates = {"recall_80_and_fpr_1": results["A+B"]["recall"] >= .8 and results["A+B"]["fpr"] <= .01,
             "AB_exceeds_A": bool(ci and ci[0] > 0),
             "AB_exceeds_both_baselines": all(c and c[0] > 0 for c in ci_baselines.values()),
             "unseen_recall_70": unseen_recall is not None and unseen_recall >= .7}
    result = {"role": "independent_post_freeze_confirmation", "metrics": results,
              "baseline_metrics": baseline_results, "ci_AB_minus_A": ci,
              "ci_AB_minus_baselines": ci_baselines, "unseen_recall": unseen_recall,
              "negative_control_pr_auc": negative_pr, "base_rate": float(test["y"].mean()),
              "gates": gates, "detection_and_ablation_gates_pass": all(gates.values()),
              "negative_control_requires_interpretation": True,
              "scope": "same-user", "positive_runs": int(test.loc[test["y"] == 1, "run_id"].nunique()),
              "input_sha256": {path: digest(path) for path in files},
              "candidate_sha256": frozen["candidate_sha256"]}
    out.mkdir(parents=True, exist_ok=True)
    (out / "confirmation.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["freeze", "evaluate"])
    parser.add_argument("--candidate-dir", required=True)
    parser.add_argument("--features", required=True)
    parser.add_argument("--events", required=True)
    parser.add_argument("--runs", default="tests/runs.jsonl")
    parser.add_argument("--out")
    options = parser.parse_args()
    if options.command == "evaluate" and not options.out:
        parser.error("evaluate requires --out")
    (freeze if options.command == "freeze" else evaluate)(options)
