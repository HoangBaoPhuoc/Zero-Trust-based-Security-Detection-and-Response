#!/usr/bin/env python3
"""Rolling-origin evaluation, fixed 15/12/2026 before running: for each campaign after the first, test = that whole campaign,
past = all earlier campaigns, val = latest 20% (by time) of the past, train = the rest. Same models, grid and selection rule
as train.py. All campaigns were examined in earlier analyses (exploratory).   Usage: rolling.py {env1|env2|H5|H5b}"""
import sys
from pathlib import Path
import numpy as np
sys.path.insert(0, str(Path(__file__).resolve().parent))
import train as T
# the 'rule+specialist' side mode is not reported and crashes on the small early folds: skip it (rule+ML untouched)
src = Path(T.__file__).read_text()
assert src.count('if benign_only or y.sum() < 10:') == 1
exec(compile(src.replace('if benign_only or y.sum() < 10:', 'if True:'), T.__file__, 'exec'), T.__dict__)

ORDER = ['v1120', 'env1', 'env2', 'H5', 'H5b']
TEST = sys.argv[1]
base_load = T.load
def load():
    d, f = base_load()
    d = d[d.camp.isin(ORDER[:ORDER.index(TEST) + 1])].reset_index(drop=True)
    first = d.t0.where(d.y == 0, d.groupby(d.unit.fillna('-')).t0.transform('min'))
    past = d.camp != TEST
    cut = first[past].quantile(0.8)
    if not ((d.y == 1) & past & (first >= cut)).any():
        # added after the H5 step failed (no attack at all in val): cut where the last 20% of past attack units begin
        cut = first[past & (d.y == 1)].groupby(d.unit).min().quantile(0.8)
        print('val cut moved to the last 20% of past attack units', flush=True)
    d['split'] = np.where(~past, 'test', np.where(first >= cut, 'val', 'train'))
    print('attack units per split:', d[d.y == 1].groupby('split').unit.nunique().to_dict(), flush=True)
    return d, f
T.load, T.HERE = load, T.ROOT/f'train/rolling/{TEST}'
(T.HERE/'models').mkdir(parents=True, exist_ok=True)
(T.HERE/'results').mkdir(exist_ok=True)
T.tune(); T.test()
