#!/usr/bin/env python3
"""A vs A+B on slow-drip (unseen-variant) BOLA windows. Development diagnostic, NOT confirmation.

Why: the protocol's selection set only holds burst positives (`train:*`), where A is near ceiling,
so A+B>A cannot show there. The proposal also requires recall on variants unseen in training, and
that is where A is weak. Same fit/calibration/test chunk split as the 14/11 development protocol:
fit c0001-13 on `train:*` positives only, threshold from calibration (c0015-18) negatives at FPR 1%,
test c0019-22. Historical slow-drip holdouts were already inspected, so every number here is
exploratory. Reports every recipe and every comparison; no winner is selected.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score
from xgboost import XGBClassifier

import ab_features as ab
import bola_experiment as exp

A = list(ab.A_COLS)
B_CORE = list(ab.B_CORE)
B_CONTEXT = list(ab.B_CONTEXT)
CTX = ['ctx_n_obj_30m', 'ctx_n_uuid_30m', 'ctx_n_obj_2h', 'ctx_n_uuid_2h', 'ctx_obj_unseen_30m', 'ctx_obj_unseen_1h',
       'ctx_uuid_unseen_30m', 'ctx_uuid_unseen_1h', 'ctx_frac_obj_unseen_30m', 'ctx_frac_uuid_unseen_30m']
HC = ['hc_identity_object_fraction', 'hc_object_route_entropy']
RB = ['rb_n_trace', 'rb_mean_hops', 'rb_mean_branching', 'rb_unseen_graph_rate', 'rb_graph_surprise',
      'rb_new_route_edge_rate', 'rb_rare_crosscloud_graph_rate']
IB = ['ib_new_object_route_rate', 'ib_known_object_new_route_rate', 'ib_object_multisource_rate',
      'ib_object_route_entropy', 'ib_object_crosscloud_rate']
STRONG = CTX + HC
RECIPES = {
    'A': A, 'A+B_CORE': A + B_CORE, 'A+B_CORE+B_CONTEXT': A + B_CORE + B_CONTEXT, 'A+B_REQUEST_GRAPH': A + RB,
    'A+B_WORKLOAD_OBJECT': A + IB, 'A+B_PLUS': A + B_CORE + IB, 'A_strong': A + STRONG,
    'A_strong+B_CORE': A + STRONG + B_CORE, 'A_strong+B_WORKLOAD_OBJECT': A + STRONG + IB,
    'A_strong+B_PLUS': A + STRONG + B_CORE + IB,
}
RULES = {'rule_n_obj': 'n_obj', 'rule_n_obj_new': 'n_obj_new'}
COMPARISONS = [('A+B_CORE', 'A'), ('A+B_CORE+B_CONTEXT', 'A'), ('A+B_REQUEST_GRAPH', 'A'), ('A+B_WORKLOAD_OBJECT', 'A'),
               ('A+B_PLUS', 'A'), ('A_strong+B_CORE', 'A_strong'), ('A_strong+B_WORKLOAD_OBJECT', 'A_strong'),
               ('A_strong+B_PLUS', 'A_strong'), ('A_strong+B_PLUS', 'A_strong+B_CORE'), ('A', 'rule_n_obj')]
PARAMS = dict(n_estimators=300, max_depth=4, learning_rate=.05, min_child_weight=10, subsample=.8, colsample_bytree=.6)
PROTOCOL = dict(bootstrap_block_seconds=7500, bootstrap_repeats=1000, seed=11, target_fpr=.01)
# fit chunks <= fit_max; calibration chunks cal_lo..cal_hi; test chunks test_lo..test_hi (buffers between them)
SPLITS = {'primary': dict(fit_max=13, cal_lo=15, cal_hi=18, test_lo=19, test_hi=22),
          'earlier': dict(fit_max=9, cal_lo=11, cal_hi=13, test_lo=15, test_hi=18),
          'middle': dict(fit_max=11, cal_lo=13, cal_hi=16, test_lo=17, test_hi=20)}


def prepare(frame):
    d = frame[frame.label.isin(['benign', 'benign_noise', 'attack']) & (frame.hist_sec >= 1800)].copy()
    d = d[(d.label != 'attack') | (d.scenario == 'bola')].copy()
    for c in ('variant_group', 'run_id', 'scenario'):
        d[c] = d[c].fillna('').astype(str)
    d['chunk'] = d.chunk_id.str[1:5].astype(int)
    d['y'] = d.label.eq('attack').astype(int)
    d['slow'] = d.variant_group.str.startswith('holdout')
    d['pair_id'] = ''
    return d.reset_index(drop=True)


def fit_models(fit, seed=0, shuffle=False):
    y = fit.y.to_numpy().copy()
    if shuffle:
        y = np.random.default_rng(seed).permutation(y)
    weight = float((y == 0).sum()/max(1, y.sum()))
    return {n: XGBClassifier(**PARAMS, random_state=seed, n_jobs=2, eval_metric='aucpr', scale_pos_weight=weight)
            .fit(fit[c].astype(float), y) for n, c in RECIPES.items()}


def scores(models, frame):
    out = {n: np.asarray(m.predict_proba(frame[RECIPES[n]].astype(float))[:, 1], dtype=np.float64) for n, m in models.items()}
    out.update({n: frame[col].to_numpy(float) for n, col in RULES.items()})
    return out


def evaluate(frame, protocol=PROTOCOL, split=SPLITS['primary']):
    d = prepare(frame)
    fit = d[(d.chunk <= split['fit_max']) & ~d.slow]       # burst/train positives + all negatives
    cal = d[(d.chunk >= split['cal_lo']) & (d.chunk <= split['cal_hi'])]
    models = fit_models(fit)
    cal_neg = scores(models, cal[cal.y == 0])
    cutoffs = {n: exp.threshold(s, protocol['target_fpr']) for n, s in cal_neg.items()}
    report = dict(role='slow_drip_development_diagnostic_not_confirmation', fit_positive_windows=int(fit.y.sum()),
                  fit_positive_runs=int(fit[fit.y == 1].run_id.nunique()), calibration_negatives=int((cal.y == 0).sum()))
    control = fit_models(fit, seed=5, shuffle=True)         # negative control: shuffled fit labels
    for name, selector in (('slow_unseen_variants', lambda t: (t.y == 0) | t.slow), ('burst_seen_variants', lambda t: (t.y == 0) | ~t.slow)):
        test = d[(d.chunk >= split['test_lo']) & (d.chunk <= split['test_hi']) & selector(d)].reset_index(drop=True)
        s = scores(models, test)
        metrics = {n: exp.metrics(test, s[n], cutoffs[n], protocol['target_fpr']) for n in s}
        diffs = {a+' minus '+b: exp.difference_ci(test, s[a], s[b], protocol) for a, b in COMPARISONS}
        negative = scores(control, test)['A']
        report[name] = dict(positive_windows=int(test.y.sum()), positive_runs=int(test[test.y == 1].run_id.nunique()),
                            base_rate=float(test.y.mean()), metrics=metrics, PR_AUC_differences=diffs,
                            negative_control_A_pr_auc=float(average_precision_score(test.y, negative)))
    report['limits'] = ('Exploratory: historical holdouts were inspected; CI is a temporal-block bootstrap with no multiple-trial '
                        'correction; runs are not proven independent. Not evidence for acceptance.')
    return report


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--features', type=Path, default=Path('results/b-directions-20261114/http-controls/features.csv.gz'))
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    table = pd.read_csv(a.features)
    result = dict(splits={name: evaluate(table, PROTOCOL, split) for name, split in SPLITS.items()})
    a.out.write_text(json.dumps(result, indent=2, allow_nan=False))
    result = result['splits']['primary']
    for part in ('slow_unseen_variants', 'burst_seen_variants'):
        r = result[part]
        print(part, 'positives', r['positive_windows'], 'runs', r['positive_runs'], 'base', round(r['base_rate'], 4),
              'neg-control PR-AUC', round(r['negative_control_A_pr_auc'], 3))
        for n, m in r['metrics'].items():
            print('  %-28s PR-AUC %.3f  recall %.3f  FPR %.4f' % (n, m['pr_auc'], m['recall'], m['fpr']))
        for k, v in r['PR_AUC_differences'].items():
            print('  d', k, v['CI95'])
