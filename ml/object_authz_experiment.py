#!/usr/bin/env python3
"""Development comparison for the B_authz extension. NOT the original-B confirmation.

Fits XGBoost recipes on a fit partition, sets each threshold from calibration negatives only,
and reports the test partition. Keeps the original comparisons visible:
  A_strong+B_AUTHZ vs A_strong        (does PDP authorization context add information over HTTP?)
  A_strong+B_AUTHZ vs rule_oa_foreign (does ML add anything over the ownership rule alone?)
  A_strong+B_CORE+B_AUTHZ vs A_strong+B_CORE
`oa_*` is ownership evidence available to the PDP at request time; if the rule already solves the
case the honest conclusion is the value of authorization control, not of the model.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from xgboost import XGBClassifier

import bola_experiment as exp
import feature_contract as fc
import http_experiment_data as data
import object_authz_features as oaf

B_AUTHZ = list(oaf.COLUMNS)
# A split by information source: plain HTTP behaviour vs user-object relation. 'A' stays the proposal's A.
USER_OBJECT = ['n_obj', 'n_obj_new', 'frac_obj_new']
A_HTTP = [c for c in fc.A_COLS if c not in USER_OBJECT]
RECIPES = {
    'A_http': A_HTTP,
    'A_http+B_AUTHZ': A_HTTP + B_AUTHZ,
    'A': fc.A_COLS,
    'A+B_AUTHZ': fc.A_COLS + B_AUTHZ,
    'A_strong': fc.A_COLS + data.STRONG,
    'A_strong+B_CORE': fc.A_COLS + data.STRONG + fc.B_COLS,
    'A_strong+B_AUTHZ': fc.A_COLS + data.STRONG + B_AUTHZ,
    'A_strong+B_CORE+B_AUTHZ': fc.A_COLS + data.STRONG + fc.B_COLS + B_AUTHZ,
}
RULES = ['rule_oa_foreign']
COMPARISONS = [('A_http+B_AUTHZ', 'A_http'), ('A+B_AUTHZ', 'A'), ('A_strong+B_AUTHZ', 'A_strong'), ('A_strong+B_CORE+B_AUTHZ', 'A_strong+B_CORE'),
               ('A_strong+B_AUTHZ', 'rule_oa_foreign'), ('A_strong+B_CORE+B_AUTHZ', 'A_strong+B_AUTHZ')]


def merge(prepared_csv, authz_csv):
    keys = ['entity', 'window_start', 'window_end']
    prepared = pd.read_csv(prepared_csv)
    for col in ('pair_id', 'run_id', 'scenario', 'variant_group'):
        if col in prepared:
            prepared[col] = prepared[col].astype(object).fillna('').astype(str)
    extra = pd.read_csv(authz_csv)[keys + B_AUTHZ]
    out = prepared.merge(extra, on=keys, how='left', validate='one_to_one')
    if out[B_AUTHZ].isna().any().any():
        raise ValueError('Windows without B_authz columns; build them from the same dataset')
    return out


def _model(frame, columns, seed):
    y = frame.y.to_numpy()
    return XGBClassifier(**exp.PARAMS, random_state=seed, n_jobs=2, eval_metric='aucpr',
                         scale_pos_weight=float((y == 0).sum()/max(1, y.sum()))).fit(frame[columns].astype(float), y)


def score(name, model, frame):
    if name in RULES:
        return frame.oa_foreign_rate.to_numpy(float)
    return np.asarray(model.predict_proba(frame[RECIPES[name]].astype(float))[:, 1], dtype=np.float64)


def evaluate(fit, calibration, test, protocol):
    # Same guards as the main pipeline: ordering + buffer, pairs never cross partitions,
    # no variant family both trained on and held out, no duplicated windows.
    raw = {'fit': fit, 'calibration': calibration, 'test': test}
    exp.check_splits(raw, protocol.get('buffer_seconds', 7500))
    exp.check_variant_separation(raw)
    parts = {}
    for label, frame in (('fit', fit), ('calibration', calibration), ('test', test)):
        parts[label], _ = exp.eligible(frame, protocol['minimum_history_seconds'], False)
    models = {name: _model(parts['fit'], cols, protocol['seed']) for name, cols in RECIPES.items()}
    models.update({name: None for name in RULES})
    scores = {n: {p: score(n, m, parts[p]) for p in ('calibration', 'test')} for n, m in models.items()}
    cutoffs = {n: exp.threshold(s['calibration'][parts['calibration'].y.eq(0).to_numpy()], protocol['target_fpr'])
               for n, s in scores.items()}
    metrics = {n: exp.metrics(parts['test'], scores[n]['test'], cutoffs[n], protocol['target_fpr']) for n in scores}
    comparisons = {a+' minus '+b: exp.difference_ci(parts['test'], scores[a]['test'], scores[b]['test'], protocol)
                   for a, b in COMPARISONS}
    positives = parts['test'].y.eq(1)
    return dict(
        role='B_authz_extension_development_not_confirmation', metrics=metrics, PR_AUC_differences=comparisons,
        by_label=oaf.label_audit(parts['test'].assign(label=parts['test'].label)),
        attack_windows_with_foreign_attribute=float((parts['test'].loc[positives, 'oa_n_foreign'] > 0).mean()),
        negative_windows_with_foreign_attribute=float((parts['test'].loc[~positives, 'oa_n_foreign'] > 0).mean()),
        interpretation=('If rule_oa_foreign matches the A_strong+B_AUTHZ metrics the information is the ownership '
                        'evidence itself; report authorization control value, not model gain. Names and columns are '
                        'separate from the original B_CORE.'),
        thresholds_from='calibration negatives only', independent_episode_count_verified=False)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prepared', type=Path, nargs=3, required=True, metavar=('FIT', 'CAL', 'TEST'))
    p.add_argument('--authz', type=Path, nargs=3, required=True, metavar=('FIT', 'CAL', 'TEST'))
    p.add_argument('--protocol', type=Path, required=True); p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    protocol = json.loads(a.protocol.read_text())
    frames = [merge(x, y) for x, y in zip(a.prepared, a.authz)]
    if a.out.exists():
        raise SystemExit('Preserve previous output')
    a.out.mkdir(parents=True)
    result = evaluate(*frames, protocol)
    (a.out/'report.json').write_text(json.dumps(result, indent=2, allow_nan=False))
    print(json.dumps(result['metrics'], indent=2))
