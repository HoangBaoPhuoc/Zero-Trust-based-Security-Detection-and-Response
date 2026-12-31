#!/usr/bin/env python3
"""Development-only B signal diagnosis; never changes the frozen experiment."""
import json
from pathlib import Path

import joblib
import pandas as pd

import ab_features as ab
import evaluate_ab as experiment
import develop_candidate as dev


def main():
    root = Path("results/ab-development-20261114")
    target = root / "research-b-signal.json"
    if target.exists():
        raise SystemExit("Preserve existing diagnostic")
    protocol = json.loads((root / "evaluation/protocol.json").read_text())
    x, paths = experiment.load_tables(str(root / "features/*.csv.gz"), protocol["max_development_chunk"])
    bundle = joblib.load(root / "evaluation/same-user/experiment.joblib")
    eligible = ((x["entity"].isin(bundle["metadata"]["cohort"])) & (x["hist_sec"] >= 1800)
                & (x["qa_n_http"] > 0) & (x["label"] != "attack_idle")
                & ~((x["label"] == "attack") & (x["scenario"] != "bola")))
    eligible &= (x["y"] == 0) | x["variant_group"].str.startswith("train:")
    x = x[eligible].copy()
    tr, ca, va = [x[x["chunk"].isin(protocol[k])] for k in ("fit_chunks", "calibration_chunks", "selection_chunks")]
    results = {}
    for name, columns in {"B_only": ab.B_CORE + ab.B_CONTEXT,
                          "PDP_decision_only": ["b_pdp_deny_count", "b_pdp_deny_rate"],
                          "recent_graph_only": ab.B_CONTEXT}.items():
        model = dev.fit(tr, columns, bundle["metadata"]["params"])
        threshold, _ = dev.calibrate(ca, model.predict_proba(ca[columns])[:, 1], .005)
        results[name] = dev.metrics(va, model.predict_proba(va[columns])[:, 1], threshold)
    predictions, hits = {}, {}
    for name in ("A", "A+B_core", "A+B_context"):
        obj = bundle["configs"][name]
        predictions[name] = obj["model"].predict_proba(va[obj["feature_cols"]])[:, 1]
        hits[name] = predictions[name] >= obj["threshold"]
    errors = {}
    positive = va["y"].to_numpy() == 1
    for name in ("A+B_core", "A+B_context"):
        errors[name] = {"A_missed_positive_rescued": int((positive & ~hits["A"] & hits[name]).sum()),
                        "A_detected_positive_lost": int((positive & hits["A"] & ~hits[name]).sum()),
                        "A_false_positive_removed": int((~positive & hits["A"] & ~hits[name]).sum()),
                        "new_false_positive": int((~positive & ~hits["A"] & hits[name]).sum())}
    cols = ab.B_CORE + ab.B_CONTEXT
    grouped = {str(y): {c: {"mean": float(d[c].mean()), "zero_fraction": float((d[c] == 0).mean()),
                              "unique": int(d[c].nunique())} for c in cols}
               for y, d in va.groupby("y")}
    correlation = va[ab.A_COLS + cols].corr(method="spearman").loc[cols, ab.A_COLS]
    correlations = {b: {a: float(v) for a, v in correlation.loc[b].items() if pd.notna(v)} for b in cols}
    result = {"role": "exploratory_development_diagnosis_not_confirmation", "scope": "same-user",
              "B_only_metrics": results, "fixed_threshold_error_comparison": errors,
              "B_by_label": grouped, "spearman_B_vs_A": correlations,
              "source_sha256": {str(p): ab.sha256(p) for p in paths + [Path(__file__)]},
              "interpretation": "B-alone predictiveness does not establish incremental information beyond A; no new candidate selected"}
    target.write_text(json.dumps(result, indent=2))
    print(json.dumps({"B_only_metrics": results, "fixed_threshold_error_comparison": errors}, indent=2))


if __name__ == "__main__":
    main()
