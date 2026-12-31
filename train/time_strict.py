#!/usr/bin/env python3
"""Strict time-ordered run, fixed 15/12/2026 before any result of time_split.py was read: H5b is not used at all before testing.
train = v1120, env1, env2, H5 first 24 h   val = H5 after 24 h   test = H5b after its first 6 h (same test as time_split.py)."""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import train as T

base_load = T.load
def load():
    d, f = base_load()
    start = lambda c: json.loads((T.ROOT/f'results/{c}/attacks-supp/plan.json').read_text())['start']
    h5, h5b = start('campaign-h5-20261211T0642Z'), start('campaign-h5b-20261213T0827Z')
    first = d.t0.where(d.y == 0, d.groupby(d.unit.fillna('-')).t0.transform('min'))
    d['split'] = 'train'
    d.loc[(d.camp == 'H5') & (first >= h5 + 86400), 'split'] = 'val'
    d.loc[d.camp == 'H5b', 'split'] = np.where(first[d.camp == 'H5b'] < h5b + 21600, 'unused', 'test')
    return d, f
T.load, T.HERE = load, T.ROOT/'train/time_strict'
T.tune(); T.test()
