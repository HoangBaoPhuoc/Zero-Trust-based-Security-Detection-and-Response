#!/usr/bin/env python3
"""Đặc trưng "đối tượng từng được người dùng KHÁC truy cập" (mở rộng nhóm A, quan hệ người dùng–đối tượng).

Ý tưởng: BOLA là chạm đối tượng THUỘC NGƯỜI KHÁC. `n_obj_new` chỉ nói "entity này chưa từng chạm đối tượng đó", còn
đặc trưng mới nói thêm "và đối tượng đó đã từng được entity khác truy cập trước cửa sổ này". Không phụ thuộc tốc độ
tấn công nên hy vọng giúp slow-drip. Ba đặc trưng (nhân quả: chỉ dùng lịch sử TRƯỚC đầu cửa sổ):
  n_obj_xuser       số đối tượng trong cửa sổ đã được entity khác chạm trước đầu cửa sổ
  frac_obj_xuser    n_obj_xuser / n_obj
  n_obj_new_xuser   số đối tượng vừa MỚI với entity này vừa đã được entity khác chạm trước

Hai bước (tách phần đọc log chậm, song song theo khúc, khỏi phần tính trạng thái, tuần tự và nhanh):
  python3 ml/xuser_extract.py extract --chunks "results/final/chunks/c*" --out results/final/xuser --workers 3
  python3 ml/xuser_extract.py merge --xuser results/final/xuser --features "results/final/features_v2/*.csv.gz" \
          --out results/final/xuser_feats.csv.gz
Dùng: ZT_XUSER=1 python3 ml/variant_analysis.py ...
"""
from __future__ import annotations

import argparse
import bisect
import glob
import gzip
import os
import pickle
import sys
from collections import defaultdict
from multiprocessing import Pool

import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import features_v2 as fv  # noqa: E402


def extract_chunk(args):
    chunk_dir, out_dir = args
    os.nice(15)
    cid = os.path.basename(os.path.normpath(chunk_dir))
    out = os.path.join(out_dir, cid + ".pkl.gz")
    if os.path.exists(out):
        return cid, "đã có"
    sid_map = fv.gate.build_sid_map([chunk_dir])
    trace_user, _ = fv.build_identity_maps(chunk_dir, sid_map)
    ev = []
    for e in fv.iter_events(chunk_dir, sid_map, trace_user):
        if e["objs"] and e["entity"] not in ("?", ""):
            ev.append((e["ts"], e["entity"], tuple(sorted(e["objs"]))))
    with gzip.open(out + ".tmp", "wb") as f:
        pickle.dump(ev, f)
    os.replace(out + ".tmp", out)
    return cid, len(ev)


def cmd_extract(a):
    os.makedirs(a.out, exist_ok=True)
    dirs = sorted(d for d in glob.glob(a.chunks) if os.path.isdir(d))
    print(f"[extract] {len(dirs)} khúc, {a.workers} tiến trình", flush=True)
    with Pool(a.workers) as p:
        for cid, n in p.imap_unordered(extract_chunk, [(d, a.out) for d in dirs]):
            print(f"[extract] {cid}: {n}", flush=True)


def cmd_merge(a):
    all_ev = []
    for p in sorted(glob.glob(os.path.join(a.xuser, "*.pkl.gz"))):
        with gzip.open(p, "rb") as f:
            all_ev += pickle.load(f)
    all_ev.sort(key=lambda x: x[0])
    print(f"[merge] {len(all_ev)} sự kiện có mã đối tượng", flush=True)
    order = defaultdict(list)       # đối tượng → [(ts, entity)] theo thứ tự lần đầu mỗi entity chạm
    own_first = defaultdict(dict)   # đối tượng → {entity: lần đầu}
    per_ent = defaultdict(lambda: ([], []))
    for ts, ent, objs in all_ev:
        per_ent[ent][0].append(ts); per_ent[ent][1].append(objs)
        for o in objs:
            if ent not in own_first[o]:
                own_first[o][ent] = ts
                order[o].append((ts, ent))

    def other_before(o, ent, a_):
        for t, e in order[o]:
            if t >= a_:
                return False
            if e != ent:
                return True
        return False

    rows, match, total = [], 0, 0
    for fpath in sorted(glob.glob(a.features)):
        t = pd.read_csv(fpath, usecols=["chunk_id", "window_start", "window_end", "entity", "n_obj"])
        for cid, ws, we, ent, nobj in zip(t["chunk_id"], t["window_start"], t["window_end"], t["entity"], t["n_obj"]):
            ts_l, obj_l = per_ent.get(ent, ([], []))
            lo, hi = bisect.bisect_left(ts_l, ws), bisect.bisect_left(ts_l, we)
            objs = set()
            for k in range(lo, hi):
                objs.update(obj_l[k])
            n_x = n_new_x = 0
            for o in objs:
                if other_before(o, ent, ws):
                    n_x += 1
                    if own_first[o][ent] >= ws:
                        n_new_x += 1
            total += 1
            match += int(len(objs) == int(nobj))
            rows.append((cid, ws, ent, n_x, round(n_x / max(len(objs), 1), 4), n_new_x))
        print(f"[merge] {os.path.basename(fpath)} xong", flush=True)
    out = pd.DataFrame(rows, columns=["chunk_id", "window_start", "entity", "n_obj_xuser", "frac_obj_xuser",
                                      "n_obj_new_xuser"])
    out.to_csv(a.out, index=False)
    print(f"[merge] {len(out)} dòng -> {a.out}; n_obj khớp bảng gốc: {match}/{total} ({match / max(total, 1):.4f})")


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    e = sp.add_parser("extract"); e.add_argument("--chunks", required=True); e.add_argument("--out", required=True)
    e.add_argument("--workers", type=int, default=3)
    m = sp.add_parser("merge"); m.add_argument("--xuser", required=True); m.add_argument("--features", required=True)
    m.add_argument("--out", required=True)
    a = ap.parse_args()
    {"extract": cmd_extract, "merge": cmd_merge}[a.cmd](a)


if __name__ == "__main__":
    main()
