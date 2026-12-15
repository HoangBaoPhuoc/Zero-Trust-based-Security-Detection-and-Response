#!/usr/bin/env python3
"""POST-HOC: history rule vs "any new object" rule (no ML) on every test context."""
from pathlib import Path
HERE = Path(__file__).resolve().parent
src = (HERE/'pooled_models.py').read_text().split("rows = []\ndef add")[0]
exec(src)
u.uop_windows, u.boundaries = orig_windows, orig_bounds
h.setup(OUT/'env1-shim', OUT/'env1', dict(T_EVAL=0, T_VAL=4e9, T_TEST=4e9))
e = u.build(final=True)[0]
e = e[e.part.isin(['train', 'val', 'test'])].assign(camp='env1')
d = pd.concat([d, e]).reset_index(drop=True)
for name, m in (('env2', d.camp == 'env2'), ('H5', d.camp == 'H5'), ('H5b test', (d.camp == 'H5b') & (d.part == 'test')), ('env1', d.camp == 'env1')):
    te = d[m].reset_index(drop=True)
    new = (te.new_user_object_pair_count > 0).values
    for rn, f in (('history rule', new & (te.new_obj_popularity >= 1).values), ('any new object', new)):
        r = u.metrics(f.astype(float), te, .5)
        print(f"RESULT {name:10s} {rn:16s} {round(r['unit_recall']*r['units'])}/{r['units']}  alerts/day {r['false_alerts_per_day']:.1f}", flush=True)
