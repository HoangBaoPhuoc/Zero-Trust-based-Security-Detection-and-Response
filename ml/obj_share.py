#!/usr/bin/env python3
"""Đặc trưng quan hệ người dùng–đối tượng (nhóm A): đối tượng trong cửa sổ đã bị ENTITY KHÁC chạm tới trước đó.

BOLA = truy cập hợp lệ về phương thức nhưng đối tượng thuộc người khác. n_obj_new chỉ bắt "đối tượng lần đầu thấy",
nên slow-drip gọi lặp một đối tượng của nạn nhân có n_obj_new=0. Ở đây đếm đối tượng mà một entity khác đã chạm
trước thời điểm sự kiện (nhân quả, không nhìn tương lai). Dùng cùng định nghĩa cửa sổ (5 phút, bước 60 giây)
và `iter_events`/`object_ids` của features_v2.py để khớp (entity, window_end) với bảng v2.

  python3 ml/obj_share.py --chunks "results/final/chunks/c*" --out results/final/obj_share
"""
import argparse, csv, glob, gzip, math, os, sys
from collections import defaultdict, deque
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import features_v2 as fv

WINDOW, STEP = 300, 60


def run_chunk(cd, seen_by, out_path):
    gate = fv.gate
    sid_map = gate.build_sid_map([cd])
    trace_user, _ = fv.build_identity_maps(cd, sid_map)
    cid = os.path.basename(os.path.normpath(cd))
    buf = defaultdict(deque)       # entity -> (ts, frozenset foreign, frozenset foreign_uuid)
    fh = gzip.open(out_path, "wt", newline="")
    w = csv.writer(fh)
    w.writerow(["chunk_id", "entity", "window_end", "n_obj_foreign", "n_uuid_foreign"])

    def emit(b):
        a = b - WINDOW
        for ent in list(buf):
            q = buf[ent]
            while q and q[0][0] < a:
                q.popleft()
            if not q:
                del buf[ent]
                continue
            ev = [x for x in q if x[0] < b]
            if not ev or ent in ("?", ""):
                continue
            fo = set().union(*(x[1] for x in ev)); fu = set().union(*(x[2] for x in ev))
            w.writerow([cid, ent, b, len(fo), len(fu)])

    next_b = None
    for e in fv.iter_events(cd, sid_map, trace_user):
        if next_b is None:
            next_b = (math.floor(e["ts"] / STEP) + 1) * STEP
        while e["ts"] >= next_b:
            emit(next_b); next_b += STEP
        ent = e["entity"]
        fo, fu = set(), set()
        for o in e["objs"]:
            s = seen_by[o]
            if s and (len(s) > 1 or ent not in s):
                fo.add(o)
                if o.startswith("uuid:"):
                    fu.add(o)
            s.add(ent)
        buf[ent].append((e["ts"], frozenset(fo), frozenset(fu)))
    if next_b is not None:
        end = next_b + WINDOW
        while next_b <= end and buf:
            emit(next_b); next_b += STEP
    fh.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--chunks", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    cds = sorted(glob.glob(a.chunks))
    cds = [c for c in cds if os.path.isdir(c)]
    if a.limit:
        cds = cds[:a.limit]
    seen_by = defaultdict(set)
    import time
    for cd in cds:
        t = time.time()
        run_chunk(cd, seen_by, os.path.join(a.out, os.path.basename(cd) + "__objshare.csv.gz"))
        print(f"[obj_share] {os.path.basename(cd)} xong {time.time()-t:.0f}s, objs={len(seen_by)}", flush=True)
