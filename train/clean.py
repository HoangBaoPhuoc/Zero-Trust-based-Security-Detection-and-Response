#!/usr/bin/env python3
"""Clean retrain on H6 WITHOUT response-size features (size gave attack reports away). Written 19/12/2026 AFTER the H6 test
was scored, so every number from here is exploratory. Same data split, models, grids and selection rule as train/h6.py.
  ml-venv/bin/python train/clean.py tune|test      # outputs in train/clean/ ; frozen train/h6/ is not touched"""
import sys
sys.dont_write_bytecode = True
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/'ml')]
import h6, train as T

SIZE = ['resp_bytes_sum', 'A_bytes_sum', 'A_bytes_max']
C = HERE.parent/'results/campaign-h6-20261216T1506Z'
s = h6.plan_start(C)
T.Part = h6.Part
T.HERE = HERE/'clean'
for d in ('models', 'results', 'build'):
    (T.HERE/d).mkdir(parents=True, exist_ok=True)
load = h6.make_load(C, 'H6', s, s + 4 * 3600, s + 12 * 3600, s + 14 * 3600, T.HERE/'build', True)


def clean_load():
    d, feats = load()
    return d, [f for f in feats if f not in SIZE]


T.load = clean_load
{'tune': T.tune, 'test': T.test}[sys.argv[1]]()
