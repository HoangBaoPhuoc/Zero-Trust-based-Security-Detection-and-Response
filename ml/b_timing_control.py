#!/usr/bin/env python3
"""HTTP-only matched-delay control; separates trace timing from identity value."""
from bisect import bisect_left
from collections import Counter, defaultdict
import argparse
import json
from pathlib import Path
import time

import joblib
import pandas as pd

import ab_features as ab
from b_direction_features import requests
from evaluate_b_directions import A_SETS
import develop_candidate as dev
import evaluate as ev

COLS = ["hcd_n_obj", "hcd_new_object_route_rate", "hcd_route_entropy", "hcd_identity_object_fraction"]


def summaries(events):
    # Source separation happens before request grouping; no OPA timing or identities enter.
    traces, _ = requests([e for e in events if e["stream"] == "envoy"])
    return traces


def derive(windows, traces):
    times = [t["ts"] for t in traces]
    counts, lo, hi, output = Counter(), 0, 0, {}
    for index, row in windows.sort_values("window_start").iterrows():
        a, b = row.window_start, row.window_end
        low, high = bisect_left(times, a - 7200), bisect_left(times, a)
        for i in range(lo, min(low, hi)):
            counts.subtract((traces[i]["route"], obj) for obj in traces[i]["http_objects"])
        for i in range(max(hi, low), high):
            counts.update((traces[i]["route"], obj) for obj in traces[i]["http_objects"])
        lo, hi = low, high
        bindings = [(t["route"], obj) for t in traces[high:bisect_left(times, b)] for obj in t["http_objects"]]
        unique = set(bindings)
        output[index] = {"hcd_n_obj": len({obj for _, obj in bindings}),
                         "hcd_new_object_route_rate": sum(counts[k] == 0 for k in unique) / len(unique) if unique else float("nan"),
                         "hcd_route_entropy": ab.fv._entropy([r for r, _ in bindings]) if bindings else float("nan"),
                         "hcd_identity_object_fraction": sum(r[1].startswith("/identity/") for r, _ in bindings) / len(bindings) if bindings else float("nan")}
    return output


def build(frame, cache, cohort):
    frame = frame[frame.entity.isin(cohort)].copy()
    previous, values = defaultdict(list), {}
    for path in sorted(cache.glob("*.jsonl.gz")):
        cid = path.name.removesuffix(".jsonl.gz")
        windows = frame[frame.chunk_id == cid]
        if windows.empty:
            continue
        by_user = defaultdict(list)
        for e in ab.read_cache(path):
            if e["stream"] == "envoy" and e["entity"] in cohort:
                by_user[e["entity"]].append(e)
        for user, rows in windows.groupby("entity"):
            seq = [e for e in previous[user] if e["ts"] >= rows.window_start.min() - 7500] + by_user[user]
            values.update(derive(rows, summaries(seq)))
            previous[user] = [e for e in seq if e["ts"] >= rows.window_end.max() - 7500]
    frame[COLS] = pd.DataFrame.from_dict(values, orient="index").reindex(frame.index)
    return frame


def run(args):
    if (args.out / "result.json").exists():
        raise ValueError("Preserve prior diagnosis")
    reference = json.loads(Path("results/b-directions-20261114/evaluation/comparison.json").read_text())
    p = reference["parent_protocol"]
    frame = pd.read_csv(args.features)
    if args.command == "develop":
        if (frame.chunk_id.str[:5] > "c0022").any():
            raise ValueError("Refuse historical test")
        cohort = reference["cohort"]
    else:
        manifest = json.loads((args.model_dir / "freeze.json").read_text())
        for f, checksum in manifest["sha256"].items():
            if ab.sha256(f) != checksum:
                raise ValueError("Changed after freeze: " + f)
        if frame.window_start.min() <= manifest["frozen_at_epoch"]:
            raise ValueError("Data predates freeze")
        frozen = joblib.load(args.model_dir / "models.joblib")
        cohort = frozen["cohort"]
    frame = build(frame, args.cache, cohort)
    for c in ("variant_group", "scenario", "run_id"):
        frame[c] = frame[c].astype("object").fillna("").astype(str)
    frame["y"] = ((frame.label == "attack") & (frame.scenario == "bola")).astype(int)
    frame["chunk"] = frame.chunk_id.str[:5]
    frame["hour_block"] = (frame.window_start // 7200).astype(int)
    keep = ((frame.hist_sec >= 1800) & (frame.qa_n_http > 0) & (frame.label != "attack_idle")
            & ~((frame.label == "attack") & (frame.scenario != "bola")))
    if args.command == "develop":
        keep &= (frame.y == 0) | frame.variant_group.str.startswith("train:")
    d = frame[keep]
    if args.command == "develop":
        tr, ca, va = [d[d.chunk.isin(p[k])] for k in ("fit_chunks", "calibration_chunks", "selection_chunks")]
        models = {}
        for name, cols in {"A_base+HTTP_matched_delay": A_SETS["A_base"] + COLS,
                           "A_strong+HTTP_matched_delay": A_SETS["A_strong"] + COLS}.items():
            model = dev.fit(tr, cols, reference["params"])
            threshold, _ = dev.calibrate(ca, model.predict_proba(ca[cols])[:, 1], .005)
            models[name] = {"model": model, "feature_cols": cols, "threshold": threshold}
    else:
        va, models = d, frozen["models"]
    args.out.mkdir(parents=True, exist_ok=True)
    results = {}
    for name, obj in models.items():
        scores = obj["model"].predict_proba(va[obj["feature_cols"]])[:, 1]
        results[name] = dev.metrics(va, scores, obj["threshold"])
    result = {"role": "post_hoc_HTTP_matched_delay_control" if args.command == "develop" else "post_freeze_HTTP_matched_delay_control",
              "results": results, "no_OPA_events_or_principals_used": True,
              "purpose": "Do not attribute the fixed 5s observation deadline or ordinary object history to workload identity",
              "source_sha256": {str(f): ab.sha256(f) for f in [args.features, Path(__file__)]}}
    (args.out / "result.json").write_text(json.dumps(result, indent=2))
    va[["chunk_id", "entity", "window_start"] + COLS].to_csv(args.out / "derived.csv.gz", index=False)
    if args.command == "develop":
        joblib.dump({"models": models, "cohort": cohort}, args.out / "models.joblib")
        manifest = {"frozen_at_epoch": time.time(), "no_refit_or_recalibration": True,
                    "sha256": {str(f): ab.sha256(f) for f in [args.out / "models.joblib", Path(__file__),
                                Path("ml/b_direction_features.py"), Path("ml/ab_features.py"), Path("ml/evaluate_b_directions.py")]}}
        (args.out / "freeze.json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["develop", "confirm"])
    parser.add_argument("--features", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--model-dir", type=Path)
    options = parser.parse_args()
    if options.command == "confirm" and not options.model_dir:
        parser.error("confirm requires --model-dir")
    run(options)
