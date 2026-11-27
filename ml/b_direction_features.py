"""Causal per-request graph and workload/object interaction experiments."""
from bisect import bisect_left
from collections import Counter, defaultdict
import argparse
import json
import math
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pandas as pd

import ab_features as ab
from object_context import add_object_context

REQUEST_B = ["rb_n_trace", "rb_mean_hops", "rb_mean_branching", "rb_unseen_graph_rate",
             "rb_graph_surprise", "rb_new_route_edge_rate", "rb_rare_crosscloud_graph_rate"]
INTERACTION_B = ["ib_new_object_route_rate", "ib_known_object_new_route_rate",
                 "ib_object_multisource_rate", "ib_object_route_entropy", "ib_object_crosscloud_rate"]
QA = ["qa_trace_events", "qa_late_trace_events", "qa_trace_without_id", "qa_valid_trace_fraction"]


def route(event):
    parts = urlsplit(event.get("path") or "")
    keys = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    return event.get("method") or "", ab.fv.norm_path(parts.path) + ("?" + "&".join(keys) if keys else "")


def requests(events, delay=5):
    """Deterministic observation deadline avoids peeking at future trace completion."""
    groups, missing = defaultdict(list), 0
    for event in events:
        if event["stream"] not in ("envoy", "opa"):
            continue
        if not event.get("req_id"):
            missing += 1
            continue
        groups[event["req_id"]].append(event)
    output, late = [], 0
    for rid, records in groups.items():
        ordered = sorted(records, key=lambda e: (e["ts"], e["stream"], e.get("path") or ""))
        deadline = ordered[0]["ts"] + delay
        observed = [e for e in ordered if e["ts"] < deadline]
        late += len(ordered) - len(observed)
        http = [e for e in observed if e["stream"] == "envoy"]
        anchor = http[0] if http else observed[0]
        opa = [e for e in observed if e["stream"] == "opa"]
        edges = frozenset(ab.pair(e) for e in opa if ab.pair(e))
        bindings = frozenset((ab.pair(e), obj) for e in opa if ab.pair(e) for obj in e["objs"])
        output.append({"ts": deadline, "route": route(anchor), "graph": edges,
                       "bindings": bindings, "http_objects": frozenset().union(*(e["objs"] for e in http)),
                       "crosscloud": any(ab.cross(edge) for edge in edges)})
    return sorted(output, key=lambda r: r["ts"]), {"events": sum(map(len, groups.values())), "late": late, "without_id": missing}


class Context:
    def __init__(self, traces):
        self.traces = traces
        self.times = [t["ts"] for t in traces]
        self.lo = self.hi = 0
        self.routes, self.graphs, self.edges, self.bindings, self.objects = [Counter() for _ in range(5)]

    def update(self, trace, delta):
        r = trace["route"]
        if trace["graph"]:
            self.routes[r] += delta
            self.graphs[(r, trace["graph"])] += delta
        for edge in trace["graph"]:
            self.edges[(r, edge)] += delta
        for binding in trace["bindings"]:
            self.bindings[(r, binding)] += delta
        for obj in trace["http_objects"]:
            self.objects[obj] += delta

    def features(self, start, end):
        lo, hi = bisect_left(self.times, start - 7200), bisect_left(self.times, start)
        if lo < self.lo or hi < self.hi:
            raise ValueError("windows must advance")
        for i in range(self.lo, min(lo, self.hi)):
            self.update(self.traces[i], -1)
        for i in range(max(self.hi, lo), hi):
            self.update(self.traces[i], 1)
        self.lo, self.hi = lo, hi
        current = self.traces[hi:bisect_left(self.times, end)]
        valid = [t for t in current if t["graph"]]
        n = len(valid)
        route_graphs = defaultdict(set)
        # Iterate only live history; zero counters are deliberately ignored.
        for t in self.traces[lo:hi]:
            route_graphs[t["route"]].add(t["graph"])
        surprise, unseen, edges_new, edge_count = [], 0, 0, 0
        cross_rare, crosses = 0, 0
        branch = []
        bindings, object_sources, object_edges = set(), defaultdict(set), Counter()
        for t in valid:
            r, g = t["route"], t["graph"]
            count = self.graphs[(r, g)]
            unseen += count == 0
            surprise.append(-math.log((count + 1) / (self.routes[r] + len(route_graphs[r]) + 1)))
            degrees = Counter(src for src, _ in g)
            branch.append(sum(degree > 1 for degree in degrees.values()))
            for edge in g:
                edges_new += self.edges[(r, edge)] == 0
                edge_count += 1
            if t["crosscloud"]:
                crosses += 1
                cross_rare += count == 0
            for edge, obj in t["bindings"]:
                bindings.add((r, (edge, obj)))
                object_sources[obj].add(edge[0])
                object_edges[edge] += 1
        known = [key for key in bindings if self.objects[key[1][1]] > 0]
        values = {"rb_n_trace": len(current), "rb_mean_hops": sum(len(t["graph"]) for t in valid) / n if n else float("nan"),
                  "rb_mean_branching": sum(branch) / n if n else float("nan"),
                  "rb_unseen_graph_rate": unseen / n if n else float("nan"),
                  "rb_graph_surprise": sum(surprise) / n if n else float("nan"),
                  "rb_new_route_edge_rate": edges_new / edge_count if edge_count else float("nan"),
                  "rb_rare_crosscloud_graph_rate": cross_rare / crosses if crosses else float("nan"),
                  "ib_new_object_route_rate": sum(self.bindings[key] == 0 for key in bindings) / len(bindings) if bindings else float("nan"),
                  "ib_known_object_new_route_rate": sum(self.bindings[key] == 0 for key in known) / len(known) if known else float("nan"),
                  "ib_object_multisource_rate": sum(len(sources) > 1 for sources in object_sources.values()) / len(object_sources) if object_sources else float("nan"),
                  "ib_object_route_entropy": ab.fv._entropy([edge for edge, count in object_edges.items() for _ in range(count)]) if object_edges else float("nan"),
                  "ib_object_crosscloud_rate": sum(ab.cross(edge) for _, (edge, _) in bindings) / len(bindings) if bindings else float("nan"),
                  "qa_valid_trace_fraction": n / len(current) if current else 0}
        return values


def build(args):
    args.out.mkdir(parents=True, exist_ok=True)
    if (args.out / "features.csv.gz").exists():
        raise ValueError("Preserve existing experiment outputs")
    frames, history, audit = [], defaultdict(list), []
    for path in sorted(args.cache.glob("*.jsonl.gz")):
        cid = path.name.removesuffix(".jsonl.gz")
        if cid[:5] > args.max_chunk:
            continue
        base = args.features / (cid + "__features_ab_w300s60.csv.gz")
        if not base.exists():
            continue
        frame = pd.read_csv(base)
        current = defaultdict(list)
        for event in ab.read_cache(path):
            current[event["entity"]].append(event)
        rows, qa = {}, {}
        http_events = []
        for entity, records in current.items():
            windows = frame[frame["entity"] == entity].sort_values("window_start")
            if windows.empty:
                continue
            start, end = windows.window_start.min(), windows.window_end.max()
            # Include enough earlier raw events for 2h contexts and trace deadline.
            seq = [e for e in history[entity] if e["ts"] >= start - 7500] + records
            traces, quality = requests(seq)
            context = Context(traces)
            qa[entity] = quality
            for index, window in windows.iterrows():
                rows[index] = context.features(window.window_start, window.window_end)
            http_events += [(e["ts"], entity, tuple(e["objs"])) for e in seq if e["stream"] == "envoy"]
            history[entity] = [e for e in seq if e["ts"] >= end - 7500]
        frame = add_object_context(frame, http_events)
        additions = pd.DataFrame.from_dict(rows, orient="index")
        frame[additions.columns] = additions.reindex(frame.index)
        frames.append(frame)
        audit.append({"chunk": cid, "rows": len(frame), "entities": qa, "cache_sha256": ab.sha256(path), "base_sha256": ab.sha256(base)})
        print(json.dumps({"chunk": cid, "rows": len(frame), "late_trace_events": sum(x["late"] for x in qa.values())}), flush=True)
    pd.concat(frames, ignore_index=True).to_csv(args.out / "features.csv.gz", index=False)
    (args.out / "feature-audit.json").write_text(json.dumps({"chunks": audit, "code_sha256": ab.sha256(__file__), "delay": 5}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", required=True, type=Path)
    parser.add_argument("--features", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--max-chunk", default="c0022")
    build(parser.parse_args())
