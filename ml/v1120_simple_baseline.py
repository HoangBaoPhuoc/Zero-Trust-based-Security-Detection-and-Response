#!/usr/bin/env python3
"""POST-HOC check, written after the frozen 1120 result: do simpler rules (no ML) also catch everything on the same test part?"""
import sys, json
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parent))
import h5_v1 as h, uop_v8 as u
RES = u.REPO/'results/confirm-v8-1120'; C = u.REPO/'results/campaign-v8-20261120T0133Z'
ch = [json.loads(l) for p in ('bg', 'bg2') for l in open(C/p/'chunks.jsonl')]
ch = [c for c in ch if c['status'] == 'valid']
t0_, t1_ = min(c['t_start'] for c in ch), max(c['t_end'] for c in ch)
split = t0_ + .4 * (t1_ - t0_)
h.setup(RES/'shim', RES/'build', dict(T_EVAL=t0_ + 7200, T_VAL=split, T_TEST=split))
e = u.build(final=True)[0]
ustart = {x['unit_id']: x['start'] for x in json.loads((RES/'shim/attacks-supp/plan.json').read_text())['units']}
e = e[(e.cls != 'context') & (e.t0 >= split)]
te = e[(e.y == 0) | np.array([ustart.get(n, 0) >= split for n in e.unit])].reset_index(drop=True)
train = u.build(final=True)[0]
train = train[(train.cls != 'context') & (train.y == 0) & (train.t0 >= t0_ + 7200) & (train.t0 + u.W <= split)]
def two(f):
    o = te.sort_values(['user', 'win']).index.values
    s = te.loc[o]
    fol = ((s.user == s.user.shift()) & (s.win - s.win.shift() == 1)).values
    a = f[o]; out = np.zeros(len(f), bool); out[o] = a & np.r_[False, a[:-1]] & fol
    return out
new = (te.new_user_object_pair_count > 0).values
cands = {'history rule': new & (te.new_obj_popularity >= 1).values, 'any new object': new,
         'any new object, 2 windows': two(new),
         'A_frac_obj_new > p99.9 benign': (te.A_frac_obj_new > train.A_frac_obj_new.quantile(.999)).values,
         'A_frac_obj_new > p99 benign': (te.A_frac_obj_new > train.A_frac_obj_new.quantile(.99)).values}
for n, f in cands.items():
    r = u.metrics(f.astype(float), te, .5)
    print(f"{n:32s} {round(r['unit_recall']*r['units'])}/{r['units']}  false alerts/day {r['false_alerts_per_day']:.2f}")
