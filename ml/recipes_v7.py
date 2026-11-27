"""Column recipes for the three-way comparison (Rule vs A vs B). Fixed before any test window is scored.

A  = HTTP-only columns (feature_contract.A_COLS).
B  = A + ZT columns: zt_* (ml/zt_features.py) + PDP verdict columns oa_* (ml/object_authz_features_v6.py).
Ablations: B_zt_only = A + zt_*, B_oa_only = A + oa_*. Secondary (reported separately): A_strong.
The leak guard `check()` fails if A contains any ZT/B/PM column or if B is not a strict superset of A.
"""
import feature_contract as fc
import http_experiment_data as data
import object_authz_features as oaf
import zt_features

A = list(fc.A_COLS)
ZT, OA = list(zt_features.COLUMNS), list(oaf.COLUMNS)
RECIPES = {'A': A, 'B': A + ZT + OA, 'B_zt_only': A + ZT, 'B_oa_only': A + OA, 'A_strong': A + list(data.STRONG)}
FORBIDDEN_IN_A = set(ZT) | set(OA) | set(fc.B_COLS)
FORBIDDEN_PREFIXES = ('oa_', 'zt_', 'pm_', 'b_')


def check():
    leaked = [c for c in A if c in FORBIDDEN_IN_A or c.startswith(FORBIDDEN_PREFIXES)]
    if leaked:
        raise ValueError('Model A contains ZT/B columns: %s' % leaked)
    if not (set(A) < set(RECIPES['B'])):
        raise ValueError('B must be a strict superset of A')
    for name, cols in RECIPES.items():
        if len(cols) != len(set(cols)):
            raise ValueError('duplicate columns in ' + name)
    return {k: len(v) for k, v in RECIPES.items()}
