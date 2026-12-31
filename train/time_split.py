#!/usr/bin/env python3
"""Time-ordered version of train.py, fixed 15/12/2026 before running. Same models, settings and selection rule.
train = v1120 (20/11), env1 (24/11), env2 (29/11), H5 (11/12)   val = H5b first 6 h   test = H5b rest (latest), opened once.
H5b was already examined in earlier analyses (state this). Settings are re-chosen here; nothing taken from the shuffled run."""
import json, sys
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import train as T

base_load = T.load
def load():
    d, f = base_load()
    start = json.loads((T.ROOT/'results/campaign-h5b-20261213T0827Z/attacks-supp/plan.json').read_text())['start']
    first = d.t0.where(d.y == 0, d.groupby(d.unit.fillna('-')).t0.transform('min'))
    d['split'] = np.where(d.camp != 'H5b', 'train', np.where(first < start + 21600, 'val', 'test'))
    return d, f
T.load, T.HERE = load, T.ROOT/'train/time'
T.tune(); T.test()
