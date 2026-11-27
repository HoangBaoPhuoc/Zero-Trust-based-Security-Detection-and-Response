#!/usr/bin/env python3
"""Source-separated HTTP/OPA features for a new, isolated ablation experiment.

A: HTTP statistics and user-object counts from canonical Envoy records only.
B: decisions and verified workload principals from canonical OPA records only.
Shared retrospective user resolution uses BFF sessions / request IDs; it is
not an assertion that an HTTP-only deployment already exposes user IDs.
No raw tokens, cookies, or headers are written to the intermediate cache.
"""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import csv
import glob
import gzip
import hashlib
import json
import math
from multiprocessing import Pool
import os
from pathlib import Path

import features_v2 as fv

A_COLS = list(fv.FEATURES_A)
B_CORE = ["b_n_dst", "b_n_pair", "b_pair_new_entity", "b_pdp_deny_count",
          "b_pdp_deny_rate", "b_xcloud_ratio", "b_xcloud_pair_new_entity"]
B_CONTEXT = ["b_pair_rare_30m", "b_pair_rare_2h", "b_xcloud_pair_rare_30m",
             "b_edge_entropy", "b_transition_new_entity", "b_transition_rare_30m",
             "b_transition_entropy"]
QA_COLS = ["qa_n_http", "qa_n_opa", "qa_decision_coverage", "qa_principal_coverage",
           "qa_cloud_coverage", "qa_http_missing_id", "qa_opa_missing_id"]
CACHE_FIELDS = ["ts", "stream", "entity", "entity_type", "req_id", "src", "dst",
                "method", "path", "code", "decision", "bytes", "rt", "posture", "acr", "objs"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def principal(value):
    return isinstance(value, str) and value.startswith("spiffe://") and bool(value.split("/")[2])


def cloud(value):
    return fv.spiffe_cloud(value) if fv.spiffe_cloud(value) in ("aws", "openstack") else ""


def pair(event):
    if event["stream"] == "opa" and principal(event.get("src")) and principal(event.get("dst")):
        return event["src"], event["dst"]
    return None


def cross(edge):
    return bool(edge and cloud(edge[0]) and cloud(edge[1]) and cloud(edge[0]) != cloud(edge[1]))


def event_key(event):
    rid, stream = event.get("req_id"), event["stream"]
    if rid and stream == "envoy":
        return stream, event["entity"], rid, event.get("method"), event.get("path")
    if rid and stream == "opa":
        return (stream, event["entity"], rid, event.get("src"), event.get("dst"),
                event.get("method"), event.get("path"))
    # Missing IDs are not guessed from time proximity. Only exact records merge.
    return tuple(str(sorted(event.get(k, set()))) if k == "objs" else str(event.get(k))
                 for k in CACHE_FIELDS)


def deduplicate(events):
    selected = {}
    for event in events:
        key = event_key(event)
        if key not in selected or event["ts"] < selected[key]["ts"]:
            selected[key] = event
    return sorted(selected.values(), key=lambda e: e["ts"])


def identity_map(chunk, sid_map):
    users, ambiguous = {}, set()
    path = fv.gate._stream_path(str(chunk), "opa")
    if not path:
        return users, ambiguous
    with fv.gate._open_any(path) as file:
        for line in file:
            body = fv.gate._body(json.loads(line))
            headers = fv._opa_http(body).get("headers") or {}
            user, _ = fv._user_from_headers(headers, sid_map)
            rid = headers.get("x-request-id")
            if user and rid:
                if rid in users and users[rid] != user:
                    ambiguous.add(rid)
                users[rid] = user
    return {k: v for k, v in users.items() if k not in ambiguous}, ambiguous


def extract_one(task):
    chunk, out_dir = map(Path, task)
    os.nice(5)
    out, meta_path = out_dir / (chunk.name + ".jsonl.gz"), out_dir / (chunk.name + ".meta.json")
    if out.exists() and meta_path.exists():
        return json.loads(meta_path.read_text())
    sid_map = fv.gate.build_sid_map([str(chunk)])
    trace_user, ambiguous = identity_map(chunk, sid_map)
    raw, counts = [], Counter()
    for event in fv.iter_events(str(chunk), sid_map, trace_user):
        counts["raw_" + event["stream"]] += 1
        if event["entity_type"] != "user" or event["entity"] in ("", "?"):
            continue
        if event["stream"] == "envoy":
            code = event.get("code")
            event["code"] = code if code and code.isdigit() and 100 <= int(code) <= 599 else None
        raw.append(event)
        counts["user_raw_" + event["stream"]] += 1
    unique = deduplicate(raw)
    for event in unique:
        counts["canonical_" + event["stream"]] += 1
    out_dir.mkdir(parents=True, exist_ok=True)
    with gzip.open(str(out) + ".tmp", "wt") as file:
        for event in unique:
            record = dict(event, objs=sorted(event["objs"]))
            file.write(json.dumps([record.get(k) for k in CACHE_FIELDS], separators=(",", ":")) + "\n")
    os.replace(str(out) + ".tmp", out)
    meta = {"chunk_id": chunk.name, "schema": 1, "cache_fields": CACHE_FIELDS,
            "counts": dict(counts), "ambiguous_user_request_ids": len(ambiguous),
            "input_sha256": {p.name: sha256(p) for p in chunk.glob("*.jsonl.gz")},
            "extractor_sha256": sha256(__file__), "cache_sha256": sha256(out)}
    meta_path.write_text(json.dumps(meta, indent=2))
    return meta


def read_cache(path):
    with gzip.open(path, "rt") as file:
        for line in file:
            event = dict(zip(CACHE_FIELDS, json.loads(line)))
            event["objs"] = set(event["objs"])
            yield event


class History:
    def __init__(self):
        self.first_entity = {}
        self.first_object = defaultdict(dict)
        self.first_pair = defaultdict(dict)
        self.first_transition = defaultdict(dict)


class Timeline:
    def __init__(self, entity, events, history):
        self.events = deduplicate(events)
        self.times = [e["ts"] for e in self.events]
        self.pair_times = defaultdict(list)
        self.transition_times = defaultdict(list)
        self.transitions = []
        self.first_object = history.first_object[entity]
        self.first_pair = history.first_pair[entity]
        self.first_transition = history.first_transition[entity]
        previous, previous_time = None, None
        for event in self.events:
            timestamp = event["ts"]
            history.first_entity[entity] = min(history.first_entity.get(entity, timestamp), timestamp)
            if event["stream"] == "envoy":
                for obj in event["objs"]:
                    self.first_object.setdefault(obj, timestamp)
            if event["stream"] != "opa":
                continue
            edge = pair(event)
            if edge is None:
                previous, previous_time = None, None
                continue
            self.pair_times[edge].append(timestamp)
            self.first_pair.setdefault(edge, timestamp)
            if previous is not None and edge != previous and timestamp - previous_time <= 300:
                transition = previous, edge
                self.transitions.append((timestamp, transition))
                self.transition_times[transition].append(timestamp)
                self.first_transition.setdefault(transition, timestamp)
            previous, previous_time = edge, timestamp
        self.transition_ts = [t for t, _ in self.transitions]

    def window(self, start, end):
        return self.events[bisect_left(self.times, start):bisect_left(self.times, end)]


def rare(key, times, start, seconds):
    timestamps = times[key]
    before = bisect_left(timestamps, start)
    return before == 0 or timestamps[before - 1] < start - seconds


def window_features(timeline, events, start, end):
    http = [e for e in events if e["stream"] == "envoy"]
    opa = [e for e in events if e["stream"] == "opa"]
    shared = fv.window_features(http, start, timeline.first_object, {})
    result = {col: shared[col] for col in A_COLS}
    result["n_req"] = len(http)  # one canonical HTTP request per (request ID, method, path)
    decisions = [e for e in opa if isinstance(e.get("decision"), bool)]
    valid = [pair(e) for e in opa if pair(e) is not None]
    edges = set(valid)
    known_cloud = [edge for edge in valid if cloud(edge[0]) and cloud(edge[1])]
    xedges = {edge for edge in known_cloud if cross(edge)}
    trans = [value for _, value in timeline.transitions[
        bisect_left(timeline.transition_ts, start):bisect_left(timeline.transition_ts, end)]]
    transitions = set(trans)
    result.update({
        "b_n_dst": len({edge[1] for edge in edges}), "b_n_pair": len(edges),
        "b_pair_new_entity": sum(timeline.first_pair[edge] >= start for edge in edges),
        "b_pdp_deny_count": sum(e["decision"] is False for e in decisions),
        "b_pdp_deny_rate": sum(e["decision"] is False for e in decisions) / len(decisions) if decisions else float("nan"),
        "b_xcloud_ratio": sum(cross(edge) for edge in known_cloud) / len(known_cloud) if known_cloud else float("nan"),
        "b_xcloud_pair_new_entity": sum(timeline.first_pair[e] >= start for e in xedges) if known_cloud else float("nan"),
        "b_pair_rare_30m": sum(rare(e, timeline.pair_times, start, 1800) for e in edges),
        "b_pair_rare_2h": sum(rare(e, timeline.pair_times, start, 7200) for e in edges),
        "b_xcloud_pair_rare_30m": sum(rare(e, timeline.pair_times, start, 1800) for e in xedges) if known_cloud else float("nan"),
        "b_edge_entropy": fv._entropy(valid),
        "b_transition_new_entity": sum(timeline.first_transition[t] >= start for t in transitions),
        "b_transition_rare_30m": sum(rare(t, timeline.transition_times, start, 1800) for t in transitions),
        "b_transition_entropy": fv._entropy(trans),
        "qa_n_http": len(http), "qa_n_opa": len(opa),
        "qa_decision_coverage": len(decisions) / len(opa) if opa else 0,
        "qa_principal_coverage": len(valid) / len(opa) if opa else 0,
        "qa_cloud_coverage": len(known_cloud) / len(opa) if opa else 0,
        "qa_http_missing_id": sum(not e.get("req_id") for e in http),
        "qa_opa_missing_id": sum(not e.get("req_id") for e in opa),
    })
    return result


def ledger_chunks(path):
    chunks = {}
    for line in Path(path).read_text().splitlines():
        row = json.loads(line)
        if "chunk_id" in row:
            chunks.setdefault(row["chunk_id"], {}).update(row)
    return {cid: row for cid, row in chunks.items() if row.get("status") == "valid"}


def build(cache_dir, runs_file, out_dir, max_chunk):
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    chunks = ledger_chunks(runs_file)
    index = fv.RunIndex(fv.gate.load_runs(runs_file))
    history, past, metas = History(), defaultdict(list), []
    for path in sorted(Path(cache_dir).glob("*.jsonl.gz")):
        cid = path.name.removesuffix(".jsonl.gz")
        if cid[:5] > max_chunk or cid not in chunks:
            continue
        current = defaultdict(list)
        for event in read_cache(path):
            current[event["entity"]].append(event)
        row_count, labels, no_http = 0, Counter(), Counter()
        chunk = chunks[cid]
        first_end = math.ceil((chunk["t_start"] + 300) / 60) * 60
        last_end = math.floor(chunk["t_end"] / 60) * 60
        target = out_dir / f"{cid}__features_ab_w300s60.csv.gz"
        if target.exists():
            raise FileExistsError(f"Preserve previous outputs: {target}")
        with gzip.open(target, "wt", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=fv.META + A_COLS + B_CORE + B_CONTEXT + QA_COLS)
            writer.writeheader()
            for entity, records in sorted(current.items()):
                previous = [e for e in past[entity] if e["ts"] >= chunk["t_start"] - 7500]
                timeline = Timeline(entity, previous + records, history)
                for end in range(first_end, last_end + 1, 60):
                    start = end - 300
                    events = timeline.window(start, end)
                    if not events:
                        continue
                    label, run = fv.label_window(entity, start, end, events, index)
                    features = window_features(timeline, events, start, end)
                    if not features["qa_n_http"]:
                        no_http[label] += 1
                    row = {"chunk_id": cid, "entity": entity, "entity_type": "user",
                           "window_start": start, "window_end": end, "label": label,
                           "run_id": (run or {}).get("run_id", ""),
                           "scenario": fv.gate._norm_scenario((run or {}).get("scenario", "")),
                           "variant_group": (run or {}).get("variant_group", ""),
                           "hist_sec": start - history.first_entity[entity], **features}
                    writer.writerow(row)
                    row_count += 1
                    labels[label] += 1
                past[entity] = [e for e in timeline.events if e["ts"] >= chunk["t_end"] - 7500]
        meta = {"chunk_id": cid, "rows": row_count, "labels": dict(labels),
                "no_http_by_label": dict(no_http), "input_sha256": sha256(path), "table": str(target)}
        metas.append(meta)
        print(json.dumps(meta), flush=True)
    (out_dir / "ab_meta.json").write_text(json.dumps(metas, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    extract = sub.add_parser("extract")
    extract.add_argument("--chunks", required=True)
    extract.add_argument("--out", required=True)
    extract.add_argument("--workers", type=int, default=2)
    extract.add_argument("--max-chunk", default="c0022")
    make = sub.add_parser("build")
    make.add_argument("--cache", required=True)
    make.add_argument("--runs", required=True)
    make.add_argument("--out", required=True)
    make.add_argument("--max-chunk", default="c0022")
    args = parser.parse_args()
    if args.command == "build":
        build(args.cache, args.runs, args.out, args.max_chunk)
    else:
        paths = [p for p in sorted(glob.glob(args.chunks)) if Path(p).is_dir() and Path(p).name[:5] <= args.max_chunk]
        Path(args.out).mkdir(parents=True, exist_ok=True)
        with Pool(args.workers) as pool:
            for meta in pool.imap_unordered(extract_one, [(p, args.out) for p in paths]):
                print(json.dumps(meta), flush=True)


if __name__ == "__main__":
    main()
