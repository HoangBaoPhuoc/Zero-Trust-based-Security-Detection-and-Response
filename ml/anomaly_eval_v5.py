#!/usr/bin/env python3
"""Unsupervised anomaly detection on the v5 window tables: learn "normal" only, flag what deviates.

Difference from the supervised pipeline (`authz_evidence_quality`, `policy_mining_features`):
  * the model is an Isolation Forest fitted ONLY on BENIGN windows of the fit partition. Attack labels, run ids, pair ids and
    variants are never an input to training and never an input to the model;
  * labels are used afterwards, only to MEASURE: threshold = calibration-negative quantile at the target FPR, then recall /
    PR-AUC / FPR on the test partition, exactly as in the supervised pipeline (same helpers from `bola_experiment`).
Same feature groups (A, A+B_CORE, A+B_AUTHZ, A+PM, A_strong...) so the question "do the Zero Trust columns help an
anomaly detector?" can be answered with the same split, buffer and bootstrap.

Missing values: Isolation Forest does not take NaN, so NaN is replaced by the constant -1 (documented, identical in fit,
calibration and test). `foreign` evidence is almost absent from normal traffic, so an anomaly detector that sees `oa_*` will
behave much like the ownership rule; that is reported (`rule_oa_foreign`), not hidden.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

import bola_experiment as exp
from campaign_eligibility import eligible_unpaired
import feature_contract as fc
import http_experiment_data as data
import object_authz_features as oaf
import policy_mining_features as pm

FILL = -1.0
RECIPES = {
    'A': list(fc.A_COLS),
    'A+B_CORE': list(fc.A_COLS) + list(fc.B_COLS),
    'A+B_AUTHZ': list(fc.A_COLS) + list(oaf.COLUMNS),
    'A+PM': list(fc.A_COLS) + list(pm.PM_COLUMNS),
    'A_strong': list(fc.A_COLS) + list(data.STRONG),
    'A_strong+B_AUTHZ': list(fc.A_COLS) + list(data.STRONG) + list(oaf.COLUMNS),
}
RULES = {'rule_oa_foreign': 'oa_foreign_rate', 'rule_pm_other_prior': 'pm_n_obj_other_prior', 'rule_n_obj': 'n_obj'}
COMPARISONS = [('A+B_CORE', 'A'), ('A+B_AUTHZ', 'A'), ('A+PM', 'A'), ('A_strong+B_AUTHZ', 'A_strong'),
               ('A+B_AUTHZ', 'rule_oa_foreign'), ('A+PM', 'rule_pm_other_prior')]


def matrix(frame, columns):
    return frame[columns].astype(float).fillna(FILL).to_numpy()


def fit_normal(fit_frame, columns, seed, n_estimators=200):
    """Isolation Forest on benign rows only. Raises if a positive row is passed in by mistake."""
    benign = fit_frame[fit_frame.y.eq(0)]
    if benign.empty:
        raise ValueError('No benign windows to learn normal behaviour from')
    return IsolationForest(n_estimators=n_estimators, random_state=seed, n_jobs=2).fit(matrix(benign, columns))


def anomaly_score(model, frame, columns):
    """Higher = more anomalous."""
    return -model.score_samples(matrix(frame, columns))


def evaluate(fit, calibration, test, protocol, recipes=None):
    raw = {'fit': fit, 'calibration': calibration, 'test': test}
    exp.check_splits(raw, protocol.get('buffer_seconds', 7500))
    exp.check_variant_separation(raw)
    parts = {k: eligible_unpaired(v, protocol['minimum_history_seconds'])[0] for k, v in raw.items()}
    recipes = recipes or RECIPES
    scores, cutoffs = {}, {}
    for name, cols in recipes.items():
        missing = [c for c in cols if c not in parts['fit']]
        if missing:
            raise ValueError(f'{name}: missing columns {missing}')
        model = fit_normal(parts['fit'], cols, protocol['seed'])
        cal = anomaly_score(model, parts['calibration'], cols)
        scores[name] = anomaly_score(model, parts['test'], cols)
        cutoffs[name] = exp.threshold(cal[parts['calibration'].y.eq(0).to_numpy()], protocol['target_fpr'])
    for name, col in RULES.items():
        if col in parts['test']:
            scores[name] = parts['test'][col].astype(float).fillna(FILL).to_numpy()
            cal = parts['calibration'][col].astype(float).fillna(FILL).to_numpy()
            cutoffs[name] = exp.threshold(cal[parts['calibration'].y.eq(0).to_numpy()], protocol['target_fpr'])
    test_frame = parts['test']
    pairs = [(a, b) for a, b in COMPARISONS if a in scores and b in scores]
    return dict(role='B_authz_unsupervised_anomaly_detection',
                model='sklearn.IsolationForest(n_estimators=200), fitted on benign windows of the fit partition only',
                metrics={n: exp.metrics(test_frame, scores[n], cutoffs[n], protocol['target_fpr']) for n in scores},
                PR_AUC_differences={f'{a} minus {b}': exp.difference_ci(test_frame, scores[a], scores[b], protocol) for a, b in pairs},
                thresholds_from='calibration negatives only', missing_value_fill=FILL,
                fit_benign_windows=int(parts['fit'].y.eq(0).sum()), fit_attack_windows_ignored=int(parts['fit'].y.eq(1).sum()))


def read(path):
    frame = pd.read_csv(path, keep_default_na=False, na_values=['nan', 'NaN', ''])
    for col in ('pair_id', 'run_id', 'scenario', 'variant_group'):
        if col in frame:
            frame[col] = frame[col].astype(object).fillna('').astype(str)
    return frame


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prepared', type=Path, nargs=3, required=True, metavar=('FIT', 'CAL', 'TEST'),
                   help='prepared_*.csv.gz from ml/assemble_v5.py (they already hold oa_* and pm_* columns)')
    p.add_argument('--protocol', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    if a.out.exists():
        raise SystemExit(f'refusing to overwrite {a.out}')
    result = evaluate(*[read(f) for f in a.prepared], json.loads(a.protocol.read_text()))
    a.out.write_text(json.dumps(result, indent=2))
    print(json.dumps({k: v for k, v in result.items() if k != 'metrics'}, indent=2)[:3000])
