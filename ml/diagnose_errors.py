#!/usr/bin/env python3
"""Explain existing BOLA errors; output is diagnostic, never a model selector."""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from xgboost import DMatrix

import evaluate as ev


def describe(frame, cols):
    return {"windows": len(frame), "entities": frame["entity"].value_counts().to_dict(),
            "labels": frame["label"].value_counts().to_dict(),
            "median": frame[cols].median().round(4).to_dict()}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--features", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--params", required=True)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    ev.XGB_PARAMS.update(json.loads(Path(args.params).read_text()))
    ev.XGB_PARAMS["n_jobs"] = 2
    # fit() itself fixes n_jobs; leave the existing evaluator untouched.
    ev.XGB_PARAMS.pop("n_jobs")
    df, _ = ev.load(args.features)
    d = ev.prepare(df, "bola", "same-user", 1800)
    tr, va, te, split = ev.split_by_chunk(d, 3, 1)
    bundle = joblib.load(args.model)
    cols = bundle["feature_cols"]
    groups = {}
    for name, frame in (("validation", va), ("old_test", te)):
        x = frame.copy()
        x["risk"] = bundle["model"].predict_proba(x[cols])[:, 1]
        x["hit"] = x["risk"] >= bundle["threshold"]
        groups[name + "_false_positive"] = x[(x["y"] == 0) & x["hit"]]
        groups[name + "_true_negative"] = x[(x["y"] == 0) & ~x["hit"]]
        by_entity = x[x["y"] == 0].groupby("entity")["hit"].agg(["count", "sum", "mean"])
        by_entity.to_csv(args.out / f"{name}_benign_by_entity.csv")
    seen = tr[~((tr["y"] == 1) & tr["variant_group"].str.startswith("holdout:"))]
    unseen_model = ev.fit(seen[cols], seen["y"].values)
    threshold = ev.thr_at_fpr(unseen_model.predict_proba(va[cols])[:, 1][va["y"].values == 0])
    for name, frame in (("validation", va), ("old_test", te)):
        x = frame.copy()
        x["risk"] = unseen_model.predict_proba(x[cols])[:, 1]
        x["hit"] = x["risk"] >= threshold
        holdout = (x["y"] == 1) & x["variant_group"].str.startswith("holdout:")
        groups[name + "_unseen_missed"] = x[holdout & ~x["hit"]]
        groups[name + "_unseen_detected"] = x[holdout & x["hit"]]
    groups["train_burst"] = seen[seen["y"] == 1]
    groups["train_slowdrip_excluded"] = tr[(tr["y"] == 1) & tr["variant_group"].str.startswith("holdout:")]
    summaries = {name: describe(x, cols) for name, x in groups.items()}
    for name, x in groups.items():
        if "risk" not in x or x.empty:
            continue
        mdl = unseen_model if "unseen" in name else bundle["model"]
        contributions = mdl.get_booster().predict(DMatrix(x[cols]), pred_contribs=True)[:, :-1]
        summaries[name]["mean_signed_shap"] = dict(sorted(
            zip(cols, np.round(contributions.mean(axis=0), 4).tolist()),
            key=lambda pair: abs(pair[1]), reverse=True)[:12])
        # Aggregate feature rows only: no request headers, tokens, or object identifiers.
        x.to_csv(args.out / f"{name}.csv.gz", index=False)
    result = {"role": "diagnosis_only_previously_inspected_data", "split": split,
              "main_threshold": float(bundle["threshold"]), "unseen_threshold": threshold,
              "groups": summaries}
    (args.out / "diagnosis.json").write_text(json.dumps(result, indent=2, default=float))
    lines = ["# Chẩn đoán lỗi của mô hình hiện tại", "",
             "Dữ liệu test cũ đã được xem; các bảng này không chứng minh một cấu hình mới đạt.", ""]
    chosen_cols = ["n_req", "n_obj", "n_obj_new", "frac_obj_new", "obj_dens", "deny_rate", "gap_cv", "r30m_newobj_mean"]
    lines += ["| Nhóm | Cửa sổ | " + " | ".join(chosen_cols) + " |",
              "|---|---:|" + "---:|" * len(chosen_cols)]
    for name, r in summaries.items():
        lines.append(f"| {name} | {r['windows']} | " + " | ".join(str(r["median"].get(c)) for c in chosen_cols) + " |")
    for name, r in summaries.items():
        lines += ["", f"## {name}", "", f"Nhãn: {r['labels']}; entity: {r['entities']}",
                  f"SHAP trung bình có dấu: {r.get('mean_signed_shap', {})}"]
    (args.out / "diagnosis.md").write_text("\n".join(lines))
    print("\n".join(lines[:18]), flush=True)


if __name__ == "__main__":
    main()
