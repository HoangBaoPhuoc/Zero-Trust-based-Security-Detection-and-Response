#!/usr/bin/env python3
"""Regime 3 of the B_authz study: no grant evidence, entitlement inferred from authenticated access history.

`pm_*` columns are computed per (user, window) from the authenticated Envoy request history only (user->object accesses), strictly
causally (an access counts only if its FIRST occurrence is before the window start). They use no BFF grant, no `oa_*`, no label and no
owner map. The comparison is A vs A+PM vs the single-condition rule `pm_n_obj_other_prior > 0` (object already touched by another
user), plus A_strong. It is the "policy mining from logs" setting: authorization is not given, so a model learns who normally touches
what. Exploratory dev result 17/11 (old 150h data, 17 objects): the rule alone has ~30% FPR; A+PM beats A; A_strong+PM is not
consistently better than A_strong. Report all of it.
"""
import bisect
from collections import defaultdict

import numpy as np

import bola_experiment as exp
from campaign_eligibility import eligible_unpaired
import feature_contract as fc
import http_experiment_data as data
from xgboost import XGBClassifier

PM_COLUMNS = ['pm_n_obj_other_prior', 'pm_frac_obj_other_prior', 'pm_n_first_by_other', 'pm_n_unseen_anywhere', 'pm_max_other_users']
RECIPES = {'A': list(fc.A_COLS), 'A+PM': list(fc.A_COLS) + PM_COLUMNS,
           'A_strong': list(fc.A_COLS) + list(data.STRONG), 'A_strong+PM': list(fc.A_COLS) + list(data.STRONG) + PM_COLUMNS}
RULE = 'rule_pm_other_prior'


class History:
    """First access time per (object, user) and per-user event index, built once from canonical request events."""

    def __init__(self):
        self.first = defaultdict(dict)
        self.by_user = defaultdict(list)

    def add(self, ts, user, objs):
        if not objs:
            return
        self.by_user[user].append((ts, frozenset(objs)))
        for o in objs:
            cur = self.first[o].get(user)
            if cur is None or ts < cur:
                self.first[o][user] = ts

    def finish(self):
        for events in self.by_user.values():
            events.sort(key=lambda x: x[0])
        self._ts = {u: [t for t, _ in v] for u, v in self.by_user.items()}
        return self

    def window_objects(self, user, start, end):
        events = self.by_user.get(user)
        if not events:
            return set()
        lo, hi = bisect.bisect_left(self._ts[user], start), bisect.bisect_left(self._ts[user], end)
        return set().union(*(events[i][1] for i in range(lo, hi))) if hi > lo else set()

    def features(self, user, start, end):
        objs = self.window_objects(user, start, end)
        n_other = n_first_other = n_unseen = max_other = 0
        for o in objs:
            prior = {u: ts for u, ts in self.first[o].items() if ts < start}      # strictly before the window
            if not prior:
                n_unseen += 1
                continue
            others = [u for u in prior if u != user]
            n_other += bool(others)
            n_first_other += min(prior, key=prior.get) != user
            max_other = max(max_other, len(others))
        return dict(pm_n_obj_other_prior=n_other, pm_frac_obj_other_prior=n_other / len(objs) if objs else 0.0,
                    pm_n_first_by_other=n_first_other, pm_n_unseen_anywhere=n_unseen, pm_max_other_users=max_other)


def add_pm(frame, history):
    """Append PM_COLUMNS to a window table with `entity`, `window_start`, `window_end` (labels are not read)."""
    rows = [history.features(e, s, w) for e, s, w in zip(frame.entity, frame.window_start, frame.window_end)]
    out = frame.copy()
    for c in PM_COLUMNS:
        out[c] = np.array([r[c] for r in rows], dtype=float)
    return out


def _fit(frame, columns, seed):
    y = frame.y.to_numpy()
    return XGBClassifier(**exp.PARAMS, random_state=seed, n_jobs=2, eval_metric='aucpr',
                         scale_pos_weight=float((y == 0).sum() / max(1, y.sum()))).fit(frame[columns].astype(float), y)


def evaluate(fit, calibration, test, protocol):
    """Same guards and thresholding as the main pipeline. Frames must already contain PM_COLUMNS (see add_pm)."""
    raw = {'fit': fit, 'calibration': calibration, 'test': test}
    exp.check_splits(raw, protocol.get('buffer_seconds', 7500))
    exp.check_variant_separation(raw)
    parts = {k: eligible_unpaired(v, protocol['minimum_history_seconds'])[0] for k, v in raw.items()}
    scores, cutoffs = {}, {}
    for name, cols in RECIPES.items():
        model = _fit(parts['fit'], cols, protocol['seed'])
        s = {p: model.predict_proba(parts[p][cols].astype(float))[:, 1] for p in ('calibration', 'test')}
        scores[name] = s['test']
        cutoffs[name] = exp.threshold(s['calibration'][parts['calibration'].y.eq(0).to_numpy()], protocol['target_fpr'])
    rule = {p: (parts[p].pm_n_obj_other_prior > 0).astype(float).to_numpy() for p in ('calibration', 'test')}
    scores[RULE] = rule['test']
    cutoffs[RULE] = 1.0                                               # a binary rule alerts when it fires
    test_frame = parts['test']
    pairs = [('A+PM', 'A'), ('A_strong+PM', 'A_strong'), ('A+PM', RULE)]
    return dict(role='B_authz_regime3_policy_mining', metrics={n: exp.metrics(test_frame, scores[n], cutoffs[n], protocol['target_fpr'])
                                                                for n in scores},
                PR_AUC_differences={f'{a} minus {b}': exp.difference_ci(test_frame, scores[a], scores[b], protocol) for a, b in pairs},
                rule_fpr_on_test_negatives=float(rule['test'][test_frame.y.eq(0).to_numpy()].mean()),
                thresholds_from='calibration negatives only')
