#!/usr/bin/env python3
"""User-object-permission (UOP) window features from OPA (user, object, decision) joined with Envoy (bytes, status, latency).
Causal: every per-request flag uses only events with ts strictly earlier (history carried across chunks in time order).
Owner = IMPLICIT owner = first user ever seen accessing the object (proxy; real ownership is not in the logs).
Output: uo_all.csv.gz keyed (chunk_id, entity, window_start)."""
import sys, gzip, pickle, bisect, collections, math
from pathlib import Path
import numpy as np, pandas as pd
S = Path(__file__).parent
R = Path('/home/usr_23520414_gm_uit_edu_vn/KLTN/Zero-Trust-based-Security-Detection-and-Response/results')
f = pd.read_csv(R/'b-directions-20261114/features/features.csv.gz', low_memory=False,
                usecols=['chunk_id', 'entity', 'window_start', 'window_end'])
chunks = sorted(f.chunk_id.unique())
ev = []
for c in chunks:
    for e in pickle.load(gzip.open(S/'ev2'/(c+'.pkl.gz'), 'rb')):
        e['chunk'] = c; ev.append(e)
ev.sort(key=lambda e: e['ts'])
first_user, seen_users, seen_pair, seen_owner_pair = {}, collections.defaultdict(set), set(), set()
NUM = lambda s: int(s) if str(s).isdigit() else None
for e in ev:                                   # causal flags, strict time order over all chunks
    o, u = (e['kind'], e['obj']), e['user']
    own = first_user.get(o)
    e['owner'] = own
    e['cross'] = own is not None and own != u
    e['pair_new'] = (u, o) not in seen_pair
    e['owner_pair_new'] = e['cross'] and (u, own) not in seen_owner_pair
    e['n_other_users'] = len(seen_users[o] - {u})
    first_user.setdefault(o, u); seen_users[o].add(u); seen_pair.add((u, o))
    if e['cross']: seen_owner_pair.add((u, own))
    e['ok'] = e['code'] is not None and str(e['code']).startswith('2')
    e['err'] = e['code'] is not None and str(e['code'])[:1] in '45'
    e['b'] = e['bytes'] or 0
    e['num'] = NUM(e['obj'])
by_user = collections.defaultdict(list)
for e in ev: by_user[e['user']].append(e)
uts = {u: [e['ts'] for e in v] for u, v in by_user.items()}

def seq_ratio(items):
    """share of consecutive (time-ordered) NUMERIC object ids that differ by 1..2 (sequential enumeration); NaN if <2 numeric."""
    nums = [e['num'] for e in items if e['num'] is not None]
    if len(nums) < 2: return np.nan
    return sum(1 for a, b in zip(nums, nums[1:]) if a != b and abs(b - a) <= 2) / (len(nums) - 1)

hist_uniq = collections.defaultdict(list)       # per-user history of active-window unique-object counts (causal baseline)
rows = []
for c in chunks:
    sub = f[f.chunk_id == c].sort_values('window_start')
    for ent, ws, we in zip(sub.entity, sub.window_start, sub.window_end):
        v, t = by_user.get(ent, []), uts.get(ent, [])
        lo, hi = bisect.bisect_left(t, ws), bisect.bisect_left(t, we)
        w = v[lo:hi]
        r = dict(chunk_id=c, entity=ent, window_start=ws)
        if not w:
            r['uo_active'] = 0; rows.append(r); continue
        objs = {e['obj'] for e in w}
        cross = [e for e in w if e['cross']]
        cross_objs = {e['obj'] for e in cross}
        l30 = v[bisect.bisect_left(t, we - 1800):hi]; l2h = v[bisect.bisect_left(t, we - 7200):hi]
        gaps = np.diff([e['ts'] for e in w]) if len(w) > 1 else np.array([300.])
        hu = hist_uniq[ent]
        base = np.mean(hu) if hu else np.nan
        r.update(
            uo_active=1,
            # --- supervisor's list
            unique_object_count=len(objs),
            resp_bytes_sum=sum(e['b'] for e in w), resp_bytes_mean=np.mean([e['b'] for e in w]),
            new_user_owner_pair_count=sum(e['owner_pair_new'] for e in w),
            cross_owner_object_count=len(cross_objs),
            object_id_sequential_ratio=seq_ratio(w),
            # --- AI-suggested user-object-permission extras
            n_req=len(w), obj_req_ratio=len(objs) / len(w),
            new_user_object_pair_count=sum(e['pair_new'] for e in w),
            cross_owner_req_share=len(cross) / len(w),
            cross_owner_ok_count=sum(e['ok'] for e in cross),            # foreign object AND served (2xx): a real exposure
            cross_owner_bytes=sum(e['b'] for e in cross),
            n_distinct_owners=len({e['owner'] for e in cross}),
            err_rate=sum(e['err'] for e in w) / len(w), n_403_404=sum(str(e['code']) in ('403', '404') for e in w),
            pdp_deny_count=sum(e['dec'] is False for e in w),
            gap_min=float(gaps.min()), gap_mean=float(gaps.mean()), obj_per_min=len(objs) / 5.0,
            bytes_per_obj=sum(e['b'] for e in w) / len(objs),
            # --- long look-back (slow-drip): trailing 30 min / 2 h, same user
            uniq_obj_30m=len({e['obj'] for e in l30}), uniq_obj_2h=len({e['obj'] for e in l2h}),
            cross_obj_30m=len({e['obj'] for e in l30 if e['cross']}), cross_obj_2h=len({e['obj'] for e in l2h if e['cross']}),
            new_pair_30m=sum(e['pair_new'] for e in l30), new_pair_2h=sum(e['pair_new'] for e in l2h),
            cross_owner_ok_2h=sum(e['ok'] and e['cross'] for e in l2h),
            uniq_obj_vs_base=(len(objs) / base) if base == base and base > 0 else np.nan,   # deviation from the user's own history
            max_obj_popularity=max(e['n_other_users'] for e in w))
        hist_uniq[ent].append(len(objs))
        rows.append(r)
out = pd.DataFrame(rows)
out.to_csv(S/'uo_all.csv.gz', index=False)
print(out.shape, 'active', int(out.uo_active.fillna(0).sum()), 'numeric-id events', sum(e['num'] is not None for e in ev), 'of', len(ev))
