#!/usr/bin/env python3
"""Analysis of the supplementary H5 campaign (docs/KE-HOACH-THU-BO-SUNG-2026-12-11.md). Written 11/12/2026 BEFORE any
train/val/test window of that campaign was scored. Designed after the env2 results were known (state this in the report).

Question: with no authorization verdict available, and legitimate users opening objects new to them (H5, delayed first
read), does supervised ML on identity + object behaviour beat the simple detectors?

  partitions : history = warm-up (before plan.start) | train = next 18 h | val = next 6 h | test = after, plus every
               holdout (slow / interleave / scan) attack window
  detectors  : no verdict used -> single feature A_frac_obj_new; two-condition rule (new object AND someone else touched
               it before); XGBoost and Random Forest on A+UOP_noPDP, with and without new_obj_popularity
               reference with verdicts -> foreign rule, foreign-or-unknown rule (all verdicts present / all masked)
  thresholds : 99th and 99.9th pct of training benign scores (ML: out-of-fold over 2 h blocks)
  selection  : on val only: unit recall, then false alerts/day (both at 99.9), then PR-AUC. Test is scored once.
  claim      : "ML beats a simple detector" at a percentile only if unit recall is not lower AND false alerts/day are
               fewer; claimed overall only if it holds at both percentiles. Reported either way.

usage: python ml/h5_v1.py audit|dev|final --campaign results/campaign-h5-20261211T0642Z
"""
import argparse, bisect, hashlib, json, sys, time
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from xgboost import XGBClassifier

sys.path.insert(0, str(Path(__file__).resolve().parent))
import uop_v8 as u  # noqa: E402

BASE = u.SETS['A+UOP_noPDP']
SETS = {'base': BASE, 'base+pop': BASE + ['new_obj_popularity']}
SINGLE = 'A_frac_obj_new'
Q = {'99': .99, '999': .999}


def add_popularity(df, wd):
    """new_obj_popularity: max number of OTHER users who had touched an object that is new to this user, in the window."""
    per_user = {n: (g.ts.values, np.where(g.pair_new.values, g.popularity.values, 0))
                for n, g in df.sort_values('ts').groupby('user')}
    out = []
    for r in wd.itertuples():
        ts, v = per_user[r.user]
        end = r.win * u.STEP
        s = v[bisect.bisect_left(ts, end - u.W):bisect.bisect_left(ts, end)]
        out.append(int(s.max()) if len(s) else 0)
    wd['new_obj_popularity'] = out
    return wd


def setup(campaign, out, bounds=None):
    u.CAMPAIGN, u.OUT = Path(campaign).resolve(), Path(out).resolve()
    u.OUT.mkdir(parents=True, exist_ok=True)
    if bounds is None:
        start = json.loads((u.CAMPAIGN / 'attacks-supp/plan.json').read_text())['start']
        bounds = dict(T_EVAL=start, T_VAL=start + 18 * 3600, T_TEST=start + 24 * 3600)
    u.boundaries = lambda: bounds
    windows = u.uop_windows
    u.uop_windows = lambda df: add_popularity(df, windows(df))


def candidates(y):
    w = max(1.0, (y == 0).sum() / max(1, y.sum()))
    for d in (2, 3, 5):
        yield 'XGBoost', f'depth={d}', lambda d=d: XGBClassifier(
            n_estimators=300, max_depth=d, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8, scale_pos_weight=w,
            n_jobs=4, random_state=0)
    yield 'RandomForest', 'leaf=5', lambda: RandomForestClassifier(
        n_estimators=300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=0)


def fit_ml(make, fit, cols):
    X, y = fit[cols].values, fit.y.values
    oof = np.zeros(len(fit))
    for i, j in GroupKFold(5).split(X, y, (fit.t0 // 7200).astype(int)):
        oof[j] = make().fit(X[i], y[i]).predict_proba(X[j])[:, 1]
    model = make().fit(X, y)
    return (lambda d: model.predict_proba(d[cols].values)[:, 1]), oof[y == 0]


RULES = {
    'new_obj AND popularity>=1': lambda d: ((d.new_user_object_pair_count > 0) & (d.new_obj_popularity >= 1)).values,
    'foreign (verdicts present)': lambda d: (d.pdp_foreign_any > 0).values,
    'foreign|unknown (verdicts present)': lambda d: ((d.pdp_foreign_any > 0) | (d.pdp_unknown_count > 0)).values,
    'foreign (all masked)': lambda d: np.zeros(len(d), bool),
    'foreign|unknown (all masked)': lambda d: np.ones(len(d), bool),
}


def evaluate(s, thr, d, ci=False):
    r = u.metrics(s, d, thr)
    flag = s > thr
    pos = d.y.values == 1
    seen = d.max_popularity.values >= 1                          # someone else touched an object of this window before
    for tag, m in (('attack_seen_obj', pos & seen), ('attack_unseen_obj', pos & ~seen)):
        r['recall|' + tag] = float(flag[m].mean()) if m.any() else np.nan
        r['n|' + tag] = int(m.sum())
    r['threshold'] = float(thr)
    if ci:
        r.update(u.bootstrap(s, d, thr))
    return r


def run(fit, te, picks, ci):
    """Fit on `fit`, score `te`. picks: [(set, model, hp, maker)] -> result rows (subset = all and each attack variant)."""
    rows = []
    variants = sorted(te[te.y == 1].cls.unique())

    def add(name, hp, pct, s, thr, boot):
        rows.append(dict(detector=name, hp=hp, pct=pct, subset='all', **evaluate(s, thr, te, boot)))
        for v in variants:
            m = ((te.y == 0) | (te.cls == v)).values
            rows.append(dict(detector=name, hp=hp, pct=pct, subset=v, **evaluate(s[m], thr, te[m].reset_index(drop=True))))

    for pct, q in Q.items():
        add('single ' + SINGLE, '', pct, te[SINGLE].values.astype(float),
            np.quantile(fit[fit.y == 0][SINGLE], q), ci)
    for name, rule in RULES.items():
        add('rule ' + name, '', '-', rule(te).astype(float), .5, False)
    for sn, mn, hp, make in picks:
        f, benign = fit_ml(make, fit, SETS[sn])
        s = f(te)
        for pct, q in Q.items():
            add(f'{mn} {sn}', hp, pct, s, np.quantile(benign, q), ci)
    return pd.DataFrame(rows)


def verdicts(res, primary):
    out = []
    for pct in Q:
        a = res[(res.detector == primary) & (res.pct == pct) & (res.subset == 'all')].iloc[0]
        for other in ('single ' + SINGLE, 'rule new_obj AND popularity>=1'):
            b = res[(res.detector == other) & res.pct.isin([pct, '-']) & (res.subset == 'all')].iloc[0]
            out.append(dict(pct=pct, ml=primary, against=other, ml_unit_recall=a.unit_recall,
                            other_unit_recall=b.unit_recall, ml_alerts_per_day=a.false_alerts_per_day,
                            other_alerts_per_day=b.false_alerts_per_day,
                            ml_beats=bool(a.unit_recall >= b.unit_recall and a.false_alerts_per_day < b.false_alerts_per_day)))
    return pd.DataFrame(out)


SHOW = ['detector', 'hp', 'pct', 'unit_recall', 'units', 'false_alerts_per_day', 'recall', 'FPR',
        'recall|attack_seen_obj', 'recall|attack_unseen_obj', 'latency_min_median', 'threshold']


def table(res):
    allr = res[res.subset == 'all']
    cols = [c for c in SHOW if c in res.columns] + [c for c in res.columns if c.startswith('FPR|HB') or c.endswith('_CI')]
    return u.mdt(allr[cols].round(3), False)


def cmd_dev(out):
    wd, meta, _ = u.build(final=False)
    assert not (wd.part == 'test').any()
    tr, va = (wd[wd.part == p].reset_index(drop=True) for p in ('train', 'val'))
    print('windows', len(tr), 'train', int(tr.y.sum()), 'attack |', len(va), 'val', int(va.y.sum()), 'attack')
    picks = [(sn, mn, hp, make) for sn in SETS for mn, hp, make in candidates(tr.y.values)]
    res = run(tr, va, picks, ci=False)
    res.to_csv(out / 'results_val.csv', index=False)
    ml = res[res.detector.str.startswith(('XGBoost', 'RandomForest')) & (res.subset == 'all') & (res.pct == '999')]
    ml = ml.sort_values(['unit_recall', 'false_alerts_per_day', 'PR_AUC'], ascending=[False, True, False], kind='stable')
    best = ml.groupby('detector', sort=False).head(1)
    sel = dict(primary=best.detector.iloc[0], hp={r.detector: r.hp for r in best.itertuples()},
               code_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), t=time.time())
    (out / 'selection.json').write_text(json.dumps(sel, indent=1))
    print(table(res))
    print(json.dumps(sel, indent=1))


def cmd_final(out):
    if (out / 'DONE').exists():
        sys.exit('final already ran: ' + (out / 'DONE').read_text())
    sel = json.loads((out / 'selection.json').read_text())
    wd, meta, _ = u.build(final=True)
    fit = wd[wd.part.isin(['train', 'val'])].reset_index(drop=True)
    te = wd[wd.part == 'test'].reset_index(drop=True)
    picks = [(sn, mn, hp, make) for sn in SETS for mn, hp, make in candidates(fit.y.values)
             if sel['hp'][f'{mn} {sn}'] == hp]
    res = run(fit, te, picks, ci=True)
    res.to_csv(out / 'results_test.csv', index=False)
    v = verdicts(res, sel['primary'])
    v.to_csv(out / 'claim.csv', index=False)
    t, units = u.summary_counts(wd)
    sub = res[res.subset != 'all'][['detector', 'pct', 'subset', 'unit_recall', 'units', 'recall']]
    md = ['# H5 supplementary campaign — final test', '', f'Primary ML (chosen on val): {sel["primary"]}', '',
          '## Windows per class x partition', '', u.mdt(t), '', '## Attack units per partition', '', u.mdt(units), '',
          '## All test windows', '', table(res), '', '## Per attack variant', '', u.mdt(sub.round(3), False), '',
          '## Claim check (declared rule)', '', u.mdt(v.round(3), False), '',
          f'ML beats BOTH simple detectors at BOTH percentiles: {bool(v.ml_beats.all())}', '']
    (out / 'summary.md').write_text('\n'.join(md))
    (out / 'DONE').write_text(time.strftime('%FT%TZ', time.gmtime()) + ' code_sha256=' +
                              hashlib.sha256(Path(__file__).read_bytes()).hexdigest() + '\n')
    print('\n'.join(md))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('command', choices=['audit', 'dev', 'final'])
    p.add_argument('--campaign', required=True)
    p.add_argument('--out', default=str(u.REPO / 'results/h5-analysis'))
    p.add_argument('--bounds', help='T_EVAL,T_VAL,T_TEST epochs (pipeline check on other data only)')
    a = p.parse_args()
    b = dict(zip(('T_EVAL', 'T_VAL', 'T_TEST'), map(float, a.bounds.split(',')))) if a.bounds else None
    setup(a.campaign, a.out, b)
    out = u.OUT
    {'audit': lambda: u.cmd_audit(False), 'dev': lambda: cmd_dev(out), 'final': lambda: cmd_final(out)}[a.command]()


if __name__ == '__main__':
    main()
