#!/usr/bin/env python3
"""Compare the ML part of the cascade (IForest, OCSVM, LOF, XGBoost on A+UOP_noPDP) on train/val only, with and without
evidence thinning. Hyper-parameters from selection.json. No test data is built or read.
usage: ~/ml-venv/bin/python3 ml/compare_models_v8.py -> results/uop-v8-analysis/compare/"""
import json, sys, warnings
from pathlib import Path
import numpy as np, pandas as pd
warnings.filterwarnings('ignore')
sys.path.insert(0, str(Path(__file__).resolve().parent))
import uop_v8 as u  # noqa: E402

MODELS = ['IForest', 'OCSVM', 'LOF', 'XGBoost']
LEVELS = [0.0, 0.5, 0.9, 1.0]
OUT = u.OUT / 'compare'


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    sel = json.load(open(u.OUT / 'selection.json'))
    wd, _, _ = u.build(final=False)
    assert not (wd.part == 'test').any()
    tr = wd[wd.part == 'train'].reset_index(drop=True); va = wd[wd.part == 'val'].reset_index(drop=True)
    objs = sorted(set(o for fo in pd.concat([tr.foreign_objs, va.foreign_objs, tr.foreign_objs_rec, va.foreign_objs_rec]).dropna()
                      for o in fo.split('|') if o))
    ml, rows = {}, []
    for mn in MODELS:
        fn, s_fit = u.fit_score(mn, sel['hp'][f'{u.CASCADE_SET}|{mn}'], tr, u.SETS[u.CASCADE_SET])
        ml[mn] = (fn(tr), fn(va))
        m = u.metrics2(ml[mn][1], va, s_fit)
        rows.append(dict(method='standalone', model=mn, p_masked=np.nan, rep=0, unit_recall=m['unit_recall'],
                         alerts_day=m['false_alerts_per_day'], unit_recall_strict=m['unit_recall_strict'],
                         alerts_day_strict=m['false_alerts_per_day_strict'], PR_AUC=m['PR_AUC']))
        u.log(mn, 'fitted')
    for p in LEVELS:
        for rep in range(u.THIN_REPS if 0 < p < 1 else 1):
            rng = np.random.RandomState(7000 + rep)       # same masks as uop_v8.thinning
            masked = set(np.array(objs)[rng.rand(len(objs)) < p]) if p < 1 else set(objs)
            f2, t2 = u.thin(tr, masked), u.thin(va, masked)
            for mn in MODELS:
                s, s_fit = u.cascade(ml[mn][1], t2, ml[mn][0], f2, True)
                m = u.metrics(s, t2, np.quantile(s_fit, .99)); ms = u.metrics(s, t2, np.quantile(s_fit, .999))
                rows.append(dict(method='CASCADE_rec', model=mn, p_masked=p, rep=rep, unit_recall=m['unit_recall'],
                                 alerts_day=m['false_alerts_per_day'], unit_recall_strict=ms['unit_recall'],
                                 alerts_day_strict=ms['false_alerts_per_day']))
        u.log('level', p, 'done')
    r = pd.DataFrame(rows); r.to_csv(OUT / 'compare_val_raw.csv', index=False)
    agg = r.groupby(['method', 'model', 'p_masked'], dropna=False)[['unit_recall', 'alerts_day', 'unit_recall_strict',
                                                                    'alerts_day_strict']].mean().round(3).reset_index()
    agg.to_csv(OUT / 'compare_val.csv', index=False)
    print(agg.to_string(index=False))


if __name__ == '__main__':
    main()
