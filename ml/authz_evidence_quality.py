#!/usr/bin/env python3
"""B_authz evidence-quality sensitivity: does the model add anything over the ownership rule?

Two views, both reported, none selected after the fact:
  1. by evidence state of the test window: `foreign` (some foreign attribute), `unknown_only` (object requests
     but no owner/foreign evidence), `owner_only`. The rule `oa_foreign_rate` can only fire on `foreign`.
  2. thinned evidence: each owner/foreign attribute is independently demoted to `unknown` with probability
     `rate` (binomial thinning, fixed seed) in fit, calibration and test alike. This SIMULATES incomplete grant
     evidence (TTL expiry, ledger loss, IDs never listed); it is a sensitivity analysis, not a measured outcome.
`oa_*` is a shadow attribute logged by the BFF; labels never enter it. Development/confirmation status is set by
the caller's partitions, not by this module.
"""
import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

import bola_experiment as exp
from campaign_eligibility import eligible_unpaired
import object_authz_experiment as oae

RATES = (0.0, 0.3, 0.5)
STATES = ('foreign', 'unknown_only', 'owner_only')


def thin(frame, rate, seed):
    """Demote each owner/foreign attribute to unknown with probability `rate`. Deterministic for a seed."""
    if not 0.0 <= rate <= 1.0:
        raise ValueError('rate must be in [0, 1]')
    rng = np.random.default_rng(seed)
    out = frame.copy()
    n_obj = out.oa_n_object.astype(int).to_numpy()
    owner = rng.binomial(out.oa_n_owner.astype(int).to_numpy(), 1.0 - rate)
    foreign = rng.binomial(out.oa_n_foreign.astype(int).to_numpy(), 1.0 - rate)
    out['oa_n_owner'], out['oa_n_foreign'] = owner, foreign
    out['oa_n_unknown'] = n_obj - owner - foreign
    safe = np.where(n_obj > 0, n_obj, 1)
    out['oa_foreign_rate'] = np.where(n_obj > 0, foreign / safe, 0.0)
    out['oa_unknown_rate'] = np.where(n_obj > 0, out.oa_n_unknown.to_numpy() / safe, 0.0)
    return out


def state(frame):
    """Evidence state per window; windows without object requests get NaN (no attribute exists)."""
    s = pd.Series(np.nan, index=frame.index, dtype=object)
    has = frame.oa_n_object > 0
    s[has & (frame.oa_n_foreign > 0)] = 'foreign'
    s[has & (frame.oa_n_foreign == 0) & (frame.oa_n_owner == 0)] = 'unknown_only'
    s[has & (frame.oa_n_foreign == 0) & (frame.oa_n_owner > 0)] = 'owner_only'
    return s


def by_state(frame, scores, cutoffs):
    """Positives/negatives, recall and FPR per evidence state for each named score."""
    st = state(frame)
    out = {}
    for name, score in scores.items():
        hit = np.asarray(score, dtype=np.float64) >= cutoffs[name]
        per = {}
        for label in STATES:
            m = (st == label).to_numpy()
            pos, neg = m & frame.y.eq(1).to_numpy(), m & frame.y.eq(0).to_numpy()
            per[label] = dict(positives=int(pos.sum()), negatives=int(neg.sum()),
                              recall=float(hit[pos].mean()) if pos.any() else None,
                              fpr=float(hit[neg].mean()) if neg.any() else None)
        out[name] = per
    return out


def evaluate_rate(fit, calibration, test, protocol, rate):
    raw = {'fit': fit, 'calibration': calibration, 'test': test}
    exp.check_splits(raw, protocol.get('buffer_seconds', 7500))
    exp.check_variant_separation(raw)
    parts = {}
    for i, (label, frame) in enumerate(raw.items()):
        frame, _ = eligible_unpaired(frame, protocol['minimum_history_seconds'])
        parts[label] = thin(frame, rate, protocol['seed'] + i) if rate > 0 else frame
    names = ('A', 'A+B_AUTHZ', 'A_strong', 'A_strong+B_AUTHZ')
    models = {n: oae._model(parts['fit'], oae.RECIPES[n], protocol['seed']) for n in names}
    models['rule_oa_foreign'] = None
    scores = {n: {p: oae.score(n, m, parts[p]) for p in ('calibration', 'test')} for n, m in models.items()}
    cutoffs = {n: exp.threshold(s['calibration'][parts['calibration'].y.eq(0).to_numpy()], protocol['target_fpr'])
               for n, s in scores.items()}
    test = parts['test']
    return dict(
        rate=rate,
        metrics={n: exp.metrics(test, scores[n]['test'], cutoffs[n], protocol['target_fpr']) for n in scores},
        PR_AUC_differences={
            'A+B_AUTHZ minus A': exp.difference_ci(test, scores['A+B_AUTHZ']['test'], scores['A']['test'], protocol),
            'A+B_AUTHZ minus rule_oa_foreign': exp.difference_ci(test, scores['A+B_AUTHZ']['test'],
                                                                  scores['rule_oa_foreign']['test'], protocol),
            'A_strong+B_AUTHZ minus A_strong': exp.difference_ci(test, scores['A_strong+B_AUTHZ']['test'],
                                                                  scores['A_strong']['test'], protocol),
            'A_strong+B_AUTHZ minus rule_oa_foreign': exp.difference_ci(
                test, scores['A_strong+B_AUTHZ']['test'], scores['rule_oa_foreign']['test'], protocol)},
        by_evidence_state=by_state(test, {n: scores[n]['test'] for n in scores}, cutoffs))


def evaluate(fit, calibration, test, protocol, rates=RATES):
    return dict(role='B_authz_evidence_quality_sensitivity', rates=list(rates),
                results=[evaluate_rate(fit, calibration, test, protocol, r) for r in rates],
                notes='Thinned rates are simulations. rate=0.0 is the logged evidence as collected. Report all rates.',
                thresholds_from='calibration negatives only')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--prepared', type=Path, nargs=3, required=True, metavar=('FIT', 'CAL', 'TEST'))
    p.add_argument('--authz', type=Path, nargs=3, required=True, metavar=('FIT', 'CAL', 'TEST'))
    p.add_argument('--protocol', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    protocol = json.loads(a.protocol.read_text())
    frames = [oae.merge(x, y) for x, y in zip(a.prepared, a.authz)]
    if a.out.exists():
        raise SystemExit('Preserve previous output')
    a.out.mkdir(parents=True)
    result = evaluate(*frames, protocol)
    (a.out / 'report.json').write_text(json.dumps(result, indent=2, allow_nan=False))
    print(json.dumps([{k: r[k] for k in ('rate',)} | {n: m['recall'] for n, m in r['metrics'].items()}
                      for r in result['results']], indent=2))
