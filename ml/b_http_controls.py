#!/usr/bin/env python3
"""Post-hoc HTTP-only controls for apparent Zero Trust object/route gains.

This diagnostic is deliberately reported separately from the preregistered
12-model suite. It never reads OPA source/destination/decision for features.
"""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path

import joblib
import pandas as pd

import ab_features as ab
from b_direction_features import route, INTERACTION_B
from evaluate_b_directions import A_SETS
import develop_candidate as dev
import evaluate as ev

HTTP_COLS = ["hc_identity_object_fraction", "hc_object_route_entropy"]


def http_features(events):
    bindings = [(route(e), obj) for e in events if e["stream"] == "envoy" for obj in e["objs"]]
    if not bindings:
        return {c: float("nan") for c in HTTP_COLS}
    return {"hc_identity_object_fraction": sum(r[1].startswith("/identity/") for r, _ in bindings) / len(bindings),
            "hc_object_route_entropy": ab.fv._entropy([r for r, _ in bindings])}


def build(source, cache):
    frame = pd.read_csv(source)
    values = {}
    for path in sorted(cache.glob("*.jsonl.gz")):
        cid = path.name.removesuffix(".jsonl.gz")
        windows = frame[frame.chunk_id == cid]
        if windows.empty:
            continue
        by_user = defaultdict(list)
        for event in ab.read_cache(path):
            if event["stream"] == "envoy":
                by_user[event["entity"]].append(event)
        for user, rows in windows.groupby("entity"):
            events = sorted(by_user[user], key=lambda e: e["ts"])
            times = [e["ts"] for e in events]
            for index, row in rows.iterrows():
                values[index] = http_features(events[bisect_left(times, row.window_start):bisect_left(times, row.window_end)])
    frame[HTTP_COLS] = pd.DataFrame.from_dict(values, orient="index").reindex(frame.index)
    return frame


def compare(args):
    if (args.out / "controls.json").exists():
        raise ValueError("Preserve previous controls")
    args.out.mkdir(parents=True, exist_ok=True)
    frame = build(args.features, args.cache)
    frame.to_csv(args.out / "features.csv.gz", index=False)
    suite = json.loads(Path("results/b-directions-20261114/evaluation/comparison.json").read_text())
    p = suite["parent_protocol"]
    frame["y"] = ((frame.label == "attack") & (frame.scenario == "bola")).astype(int)
    for c in ("variant_group", "scenario", "run_id"):
        frame[c] = frame[c].astype("object").fillna("").astype(str)
    frame["chunk"] = frame.chunk_id.str[:5]
    frame["hour_block"] = (frame.window_start // 7200).astype(int)
    keep = (frame.entity.isin(suite["cohort"]) & (frame.hist_sec >= 1800) & (frame.qa_n_http > 0)
            & (frame.label != "attack_idle") & ~((frame.label == "attack") & (frame.scenario != "bola")))
    keep &= (frame.y == 0) | frame.variant_group.str.startswith("train:")
    d = frame[keep]
    tr, ca, va = [d[d.chunk.isin(p[k])] for k in ("fit_chunks", "calibration_chunks", "selection_chunks")]
    models, results, scores = {}, {}, {}
    for a, columns in A_SETS.items():
        for use_b in (False, True):
            name = a + "+HTTP_route_control" + ("+B_workload_object" if use_b else "")
            cols = columns + HTTP_COLS + (INTERACTION_B if use_b else [])
            model = dev.fit(tr, cols, suite["params"])
            threshold, _ = dev.calibrate(ca, model.predict_proba(ca[cols])[:, 1], .005)
            values = model.predict_proba(va[cols])[:, 1]
            models[name] = {"model": model, "feature_cols": cols, "threshold": threshold}
            results[name] = dev.metrics(va, values, threshold)
            scores[name] = values
            if use_b:
                results[name]["ci_B_increment_over_same_HTTP_control"] = ev.block_bootstrap_diff(va, values, scores[a + "+HTTP_route_control"], 1000)
            print(name, json.dumps(results[name]), flush=True)
    joblib.dump({"models": models, "cohort": suite["cohort"]}, args.out / "models.joblib")
    result = {"role": "post_hoc_HTTP_provenance_control_not_confirmation", "results": results,
              "new_HTTP_columns": HTTP_COLS, "no_OPA_fields_used_to_construct_controls": True,
              "source_sha256": {str(p): ab.sha256(p) for p in (Path(__file__), args.features)}}
    (args.out / "controls.json").write_text(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--features", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args()
    compare(options)
