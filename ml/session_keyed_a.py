#!/usr/bin/env python3
"""A keyed by HTTP session (what an edge log without an identity plane can group by) vs B keyed by the
authenticated user. Development diagnostic only; reads existing event caches, never edits frozen artifacts.

A_session: the 14 proposal-A columns computed per opaque session key (cookie sid, else bearer-token hash).
Per-session object history therefore starts empty in each new session (no identity-plane mapping).
B_user: columns of the existing user-keyed table (B_CORE + ib_*), joined on (chunk, user, window_end).
"""
import argparse, gzip, hashlib, json, sys
from collections import defaultdict
from pathlib import Path
from multiprocessing import Pool

import pandas as pd
import ab_features as ab

fv = ab.fv
gate = fv.gate


def session_key(headers, sid_map):
    sid = gate._decode_sid(headers.get("cookie", "")) if headers.get("cookie") else ""
    if sid:
        return "sid:" + sid
    for k in ("x-access-token", "authorization"):
        tok = headers.get(k, "")
        if tok:
            return "tok:" + hashlib.sha1(tok.encode()).hexdigest()[:12]
    return ""


def request_sessions(chunk_dir):
    out, amb = {}, set()
    path = gate._stream_path(str(chunk_dir), "opa")
    if not path:
        return out
    with gate._open_any(path) as f:
        for line in f:
            body = gate._body(json.loads(line))
            h = fv._opa_http(body).get("headers") or {}
            rid = h.get("x-request-id")
            key = session_key(h, None)
            if rid and key:
                if rid in out and out[rid] != key:
                    amb.add(rid)
                out[rid] = key
    return {k: v for k, v in out.items() if k not in amb}


def one_chunk(task):
    cache_path, chunk_dir = task
    m = request_sessions(chunk_dir)
    return cache_path.name.removesuffix(".jsonl.gz"), m


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cache", required=True); p.add_argument("--chunks", required=True)
    p.add_argument("--runs", required=True); p.add_argument("--out", required=True)
    p.add_argument("--max-chunk", default="c0022"); p.add_argument("--workers", type=int, default=4)
    a = p.parse_args()
    chunks = ab.ledger_chunks(a.runs)
    index = fv.RunIndex(gate.load_runs(a.runs))
    caches = [c for c in sorted(Path(a.cache).glob("*.jsonl.gz")) if c.name[:5] <= a.max_chunk and c.name.removesuffix(".jsonl.gz") in chunks]
    dirs = {d.name: d for d in Path(a.chunks).iterdir() if d.is_dir()}
    with Pool(a.workers) as pool:
        maps = dict(pool.imap_unordered(one_chunk, [(c, dirs[c.name.removesuffix(".jsonl.gz")]) for c in caches]))
    history, past, rows = ab.History(), defaultdict(list), []
    for c in caches:
        cid = c.name.removesuffix(".jsonl.gz"); chunk = chunks[cid]; sm = maps[cid]
        current = defaultdict(list); n_all = n_keyed = 0
        for e in ab.read_cache(c):
            if e["stream"] != "envoy":
                continue
            n_all += 1
            key = sm.get(e["req_id"] or "")
            if not key:
                continue
            n_keyed += 1
            e = dict(e, user=e["entity"], entity=key)
            current[key].append(e)
        first_end = -(-(chunk["t_start"] + 300) // 60) * 60; last_end = int(chunk["t_end"] // 60) * 60
        for ent, recs in sorted(current.items()):
            prev = [e for e in past[ent] if e["ts"] >= chunk["t_start"] - 7500]
            tl = ab.Timeline(ent, prev + recs, history)
            for end in range(int(first_end), last_end + 1, 60):
                start = end - 300
                evs = tl.window(start, end)
                if not evs:
                    continue
                user = evs[-1]["user"]
                label, run = fv.label_window(user, start, end, evs, index)
                f = ab.window_features(tl, evs, start, end)
                rows.append(dict(chunk_id=cid, user=user, session=ent, window_end=end, label_s=label,
                                 run_id_s=(run or {}).get("run_id", ""), **{("s_" + k): f[k] for k in ab.A_COLS}))
            past[ent] = [e for e in tl.events if e["ts"] >= chunk["t_end"] - 7500]
        print(cid, "http events", n_all, "session-keyed", n_keyed, "sessions", len(current), flush=True)
    pd.DataFrame(rows).to_csv(a.out, index=False)
    print("rows", len(rows))


if __name__ == "__main__":
    main()
