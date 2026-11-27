#!/usr/bin/env python3
"""Audit recorded BOLA volume; elapsed time/UUIDs are not proof of QA or independence."""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path


def union_seconds(intervals):
    merged = []
    for start, end in sorted(intervals):
        if not all(math.isfinite(t) for t in (start, end)) or end <= start:
            raise ValueError('Invalid exposure interval')
        if not merged or start > merged[-1][1]:
            merged.append([start, end])
        else:
            merged[-1][1] = max(merged[-1][1], end)
    return sum(end-start for start, end in merged)


def audit(runs_file, dataset):
    chunks, attacks, bad_lines = {}, [], 0
    for line in runs_file.read_text().splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            bad_lines += 1
            continue
        if "chunk_id" in row:
            chunks.setdefault(row["chunk_id"], {}).update(row)
        elif row.get("class") == "attack":
            attacks.append(row)
    valid = [c for c in chunks.values() if c.get("status") == "valid"]
    def epoch(value):
        return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()
    kept = [r for r in attacks if r.get("status") == "attack" and any(
        epoch(r["t_start"]) >= c["t_start"] and epoch(r["t_end"]) <= c["t_end"] for c in valid)]
    unique = {r["run_id"]: r for r in kept}
    bola = [r for r in unique.values() if r["scenario"] == "bola"]
    summed_hours = sum(c["t_end"] - c["t_start"] for c in valid) / 3600
    hours = union_seconds((c['t_start'], c['t_end']) for c in valid) / 3600
    missing = [str(dataset / "chunks" / c["chunk_id"] / f"{stream}.jsonl.gz")
               for c in valid for stream in ("envoy", "opa", "bff")
               if not (dataset / "chunks" / c["chunk_id"] / f"{stream}.jsonl.gz").is_file()]
    return {
        "source_sha256": hashlib.sha256(runs_file.read_bytes()).hexdigest(),
        "valid_chunks": len(valid), "hours": hours,
        "chunk_statuses": dict(Counter(c.get("status") for c in chunks.values())),
        "recorded_attacks": len(unique), "recorded_BOLA_runs": len(bola),
        "independent_attacks": None, "independence_verified": False,
        "background_hours_verified": False, "background_hours": None,
        "summed_chunk_hours": summed_hours, "overlap_hours_removed": summed_hours-hours,
        "duplicate_run_ids": len(kept) - len(unique),
        "by_family": dict(Counter(r["scenario"] for r in unique.values())),
        "bola_by_entity": dict(Counter(r["target_entity"] for r in bola)),
        "bola_by_variant": dict(Counter(r["variant_group"] for r in bola)),
        "missing_raw_exports": missing, "malformed_lines": bad_lines,
        "feature_files": len(list((dataset / "features_v2").glob("*.csv.gz"))),
        "recorded_volume_target_met": hours >= 150 and len(bola) >= 100,
        "volume_criteria_pass": False,
        "note": "Recorded volume only: union elapsed hours and BOLA run IDs. Verify QA background exposure and sampling independence separately before proposal acceptance; raw clock time and UUID counts cannot establish them.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=Path("tests/runs.jsonl"))
    parser.add_argument("--dataset", type=Path, default=Path("results/final"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.runs, args.dataset)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    print(json.dumps(result, indent=2, ensure_ascii=False))
