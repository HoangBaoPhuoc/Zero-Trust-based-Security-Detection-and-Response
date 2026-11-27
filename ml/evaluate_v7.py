#!/usr/bin/env python3
"""One-shot evaluation for campaign v7: Rule (threshold, no ML, no ZT) vs A (ML, HTTP only) vs B (ML, HTTP + ZT).

Input: directory written by ml/assemble_v7.py (prepared_{fit,calibration,test_seen,test_unseen}.csv.gz).
Protocol (fixed here, before any test window is scored):
  * XGBoost with bola_experiment.PARAMS for A, B and the ablations; same labels, same fit block, same threshold procedure.
  * Alert threshold of every method = (1 - FPR) quantile of CALIBRATION negatives, FPR target 0.01.
  * Primary rule = the one of the declared candidates {request rate, deny count, object count, new-object count,
    new-object fraction} with the best calibration PR-AUC (calibration only). Candidate list declared before any v7
    calibration/test window existed: docs/DECLARATION-RULE-CANDIDATES-V7-2026-11-18.md. All candidates are HTTP-only (A columns).
  * Test blocks scored once: test_seen, test_unseen split by variant (slow / interleave).
  * H1: B vs A, H2: B vs Rule, by Recall@FPR1% and PR-AUC, paired temporal-block bootstrap CI.
  * Secondary, reported separately and NOT part of the claim: A_strong, rule oa_foreign, ablations B_zt_only / B_oa_only.
Refuses to write into an existing output directory. Do not run on partial data for conclusions.
"""
import argparse
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score
from xgboost import XGBClassifier

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / 'services' / 'bff'))
import bola_experiment as be  # noqa: E402
import campaign_eligibility  # noqa: E402
import recipes_v7  # noqa: E402

PROTOCOL = dict(minimum_history_seconds=1800, target_fpr=0.01, bootstrap_block_seconds=7500, bootstrap_repeats=1000,
                seed=23520414, xgboost_params=be.PARAMS)
RULES = {'rule_request_rate': lambda f: f.n_req.to_numpy(float),
         'rule_deny_count': lambda f: (f.pct_4xx * f.n_req).to_numpy(float),
         'rule_object_count': lambda f: f.n_obj.to_numpy(float),
         'rule_new_object_count': lambda f: f.n_obj_new.to_numpy(float),
         'rule_new_object_fraction': lambda f: f.frac_obj_new.to_numpy(float)}
SECONDARY_RULE = {'rule_oa_foreign (secondary)': lambda f: f.oa_foreign_rate.to_numpy(float)}
PARTS = ('fit', 'calibration', 'test_seen', 'test_unseen')


def load(directory):
    parts = {}
    for name in PARTS:
        frame = pd.read_csv(Path(directory) / f'prepared_{name}.csv.gz', keep_default_na=False, na_values=['nan', 'NaN'])
        for col in ('run_id', 'pair_id', 'scenario', 'variant_group'):
            frame[col] = frame[col].astype(object).fillna('').astype(str)
        parts[name], _ = campaign_eligibility.eligible_unpaired(frame, PROTOCOL['minimum_history_seconds'])
    return parts


def fit_model(frame, columns):
    y = frame.y.to_numpy()
    model = XGBClassifier(**PROTOCOL['xgboost_params'], random_state=PROTOCOL['seed'], n_jobs=2, eval_metric='aucpr',
                          scale_pos_weight=float((y == 0).sum() / max(1, y.sum())))
    return model.fit(frame[columns].astype(float), y)


def subsets(test_seen, test_unseen):
    slow = test_unseen[test_unseen.variant_group.eq('holdout:slow') | test_unseen.y.eq(0)]
    inter = test_unseen[test_unseen.variant_group.eq('holdout:interleave') | test_unseen.y.eq(0)]
    return {'test_seen': test_seen, 'test_unseen_slow': slow, 'test_unseen_interleave': inter,
            'test_all': pd.concat([test_seen, test_unseen], ignore_index=True)}


def run(directory, out):
    out = Path(out)
    if out.exists():
        raise SystemExit(f'refusing to overwrite {out}')
    recipes_v7.check()
    parts = load(directory)
    fit, cal = parts['fit'], parts['calibration']
    methods, cut = {}, {}
    # Rules: threshold from calibration negatives; primary rule picked on calibration PR-AUC only.
    for name, fn in {**RULES, **SECONDARY_RULE}.items():
        scores = fn(cal)
        cut[name] = be.threshold(scores[cal.y.to_numpy() == 0], PROTOCOL['target_fpr'])
        methods[name] = fn
    primary = max(RULES, key=lambda n: average_precision_score(cal.y, RULES[n](cal)))
    methods['Rule (primary)'], cut['Rule (primary)'] = RULES[primary], cut[primary]
    for name in ('A', 'B', 'B_zt_only', 'B_oa_only', 'A_strong'):
        cols = recipes_v7.RECIPES[name]
        model = fit_model(fit, cols)
        score = lambda f, m=model, c=cols: np.asarray(m.predict_proba(f[c].astype(float))[:, 1], dtype=np.float64)
        cut[name] = be.threshold(score(cal)[cal.y.to_numpy() == 0], PROTOCOL['target_fpr'])
        methods[name] = score
    report = dict(protocol={k: v for k, v in PROTOCOL.items() if k != 'xgboost_params'}, primary_rule=primary,
                  rows={n: dict(windows=len(f), attack=int(f.y.sum())) for n, f in parts.items()}, results={}, caveat=(
                      'Windows are not independent episodes; CI is a temporal block bootstrap. oa_foreign shares the PDP verdict with B '
                      'and is reported separately. Ownership evidence comes from BFF-learned grants.'))
    for sub_name, sub in subsets(parts['test_seen'], parts['test_unseen']).items():
        if sub.empty or sub.y.sum() == 0 or (sub.y == 0).sum() == 0:
            report['results'][sub_name] = dict(skipped='needs positive and negative windows')
            continue
        scores = {n: fn(sub) for n, fn in methods.items()}
        res = dict(metrics={n: be.metrics(sub, scores[n], cut[n], PROTOCOL['target_fpr']) for n in scores})
        res['H1_B_minus_A_PRAUC'] = be.difference_ci(sub, scores['B'], scores['A'], PROTOCOL)
        res['H2_B_minus_Rule_PRAUC'] = be.difference_ci(sub, scores['B'], scores['Rule (primary)'], PROTOCOL)
        res['secondary_B_minus_rule_oa_foreign_PRAUC'] = be.difference_ci(sub, scores['B'], scores['rule_oa_foreign (secondary)'], PROTOCOL)
        report['results'][sub_name] = res
    out.mkdir(parents=True)
    (out / 'evaluation.json').write_text(json.dumps(report, indent=2))
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--assembled', type=Path, required=True); p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(run(a.assembled, a.out), indent=2))
