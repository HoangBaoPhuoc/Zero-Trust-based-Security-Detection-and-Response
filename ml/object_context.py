"""Causal object context from observed IDs, not an ownership oracle or labels.

Every interval is half-open. Events at/after window_end never contribute.
Recent-history comparisons end at window_start, so a request cannot make its
own object look familiar. Works on unevenly spaced windows and event streams.
"""
from bisect import bisect_left
from collections import Counter, defaultdict
import gzip
from pathlib import Path
import pickle

import pandas as pd

CONTEXT_A = [
    "ctx_n_obj_30m", "ctx_n_uuid_30m", "ctx_n_obj_2h", "ctx_n_uuid_2h",
    "ctx_obj_unseen_30m", "ctx_obj_unseen_1h",
    "ctx_uuid_unseen_30m", "ctx_uuid_unseen_1h",
    "ctx_frac_obj_unseen_30m", "ctx_frac_uuid_unseen_30m",
]


class IntervalObjects:
    def __init__(self, timestamps, objects):
        self.timestamps, self.objects = timestamps, objects
        self.lo = self.hi = 0
        self.counts = Counter()

    def advance(self, start, end):
        lo = bisect_left(self.timestamps, start)
        hi = bisect_left(self.timestamps, end)
        if lo < self.lo or hi < self.hi:
            raise ValueError("windows must advance in time")
        for i in range(self.lo, min(lo, self.hi)):
            for obj in set(self.objects[i]):
                self.counts[obj] -= 1
                if self.counts[obj] == 0:
                    del self.counts[obj]
        for i in range(max(self.hi, lo), hi):
            self.counts.update(set(self.objects[i]))
        self.lo, self.hi = lo, hi
        return set(self.counts)


def load_events(cache_dir, max_chunk):
    events = []
    paths = [p for p in sorted(Path(cache_dir).glob("*.pkl.gz")) if p.name[:5] <= max_chunk]
    for path in paths:
        with gzip.open(path, "rb") as file:
            events.extend(pickle.load(file))
    return events, paths


def add_object_context(frame, events):
    by_entity = defaultdict(list)
    wanted = set(frame["entity"])
    for timestamp, entity, objects in events:
        if entity in wanted:
            by_entity[entity].append((float(timestamp), tuple(objects)))
    output = frame.copy()
    values = {}
    for entity, windows in frame.groupby("entity", sort=False):
        seq = sorted(by_entity[entity], key=lambda item: item[0])
        ts = [item[0] for item in seq]
        objs = [item[1] for item in seq]
        intervals = [IntervalObjects(ts, objs) for _ in range(5)]
        for index, row in windows.sort_values("window_end", kind="stable").iterrows():
            a, b = row["window_start"], row["window_end"]
            cur, m30, h2, prior30, prior60 = [
                it.advance(start, end) for it, (start, end) in zip(
                    intervals, ((a, b), (b - 1800, b), (b - 7200, b),
                                (a - 1800, a), (a - 3600, a)))
            ]
            uuid = {obj for obj in cur if obj.startswith("uuid:")}
            rare30, rare60 = cur - prior30, cur - prior60
            uuid30, uuid60 = uuid - prior30, uuid - prior60
            values[index] = [len(m30), sum(o.startswith("uuid:") for o in m30),
                             len(h2), sum(o.startswith("uuid:") for o in h2),
                             len(rare30), len(rare60), len(uuid30), len(uuid60),
                             len(rare30) / max(len(cur), 1), len(uuid30) / max(len(uuid), 1)]
    if not values:
        for col in CONTEXT_A:
            output[col] = pd.Series(index=output.index, dtype=float)
    else:
        derived = pd.DataFrame.from_dict(values, orient="index", columns=CONTEXT_A)
        output[CONTEXT_A] = derived.reindex(output.index)
    return output
