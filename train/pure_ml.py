#!/usr/bin/env python3
"""Exploratory Pure ML benchmark on H6-clean (NO response-size shortcuts, NO hard history rule, NO hard new-object gate).

Written 21/12/2026 AFTER H6 test was scored -> all results here are EXPLORATORY (post-hoc analysis).
Frozen `train/h6/` and `train/clean/` are NOT modified; outputs go to `train/pure_ml/results/` and `train/pure_ml/models/`.

What changes vs `train/clean.py`:
  1. Feature parity with the history rule: restores `new_obj_popularity` (18 clean features, still NO bytes features
     and NO PDP verdicts). Also evaluates the 17-feature ablation (without `new_obj_popularity`) for direct comparison.
  2. 100% Pure ML: scores EVERY window (no `self.rule` hard OR, no `self.new` hard gate).
  3. Hard-negative sample weighting: upweights benign windows with `new_user_object_pair_count > 0` during training
     so models allocate capacity to separating attacks from hard benign (H2/H5) instead of wasting splits on `~new`.
  4. Out-of-Fold (OOF) threshold calibration over 2-hour blocks on H5-era dev data (H5, H5b, H6 < S+12h; strictly
     before H6 test S+14h) instead of the tiny 8-hour H6 validation window, at two alert budgets: <=1/day (High) and <=5/day (Standard).

Usage:
  /home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python train/pure_ml.py
"""
import sys, time
sys.dont_write_bytecode = True
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import GroupKFold
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from xgboost import XGBClassifier

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT/'ml')]
import h6, train as T

SIZE = ['resp_bytes_sum', 'A_bytes_sum', 'A_bytes_max']
CAMPAIGN = ROOT/'results/campaign-h6-20261216T1506Z'
OUT = HERE/'pure_ml'
for sub in ('results', 'models'):
    (OUT/sub).mkdir(parents=True, exist_ok=True)

SEED = 0
BUDGETS = (1.0, 5.0)
QUANTILES = (.99, .995, .997, .998, .999, .9993, .9995, .9997, .9998, .9999)


def scaled(m):
    return make_pipeline(
        FunctionTransformer(np.clip, kw_args=dict(a_min=0, a_max=None)),
        FunctionTransformer(np.log1p),
        StandardScaler(),
        m,
    )


def make_weights(df, hard_neg=False):
    y = df.y.values
    w_pos = (y == 0).sum() / max(1, y.sum())
    if not hard_neg:
        return None, w_pos
    is_new = (df.new_user_object_pair_count > 0).values
    # Upweight hard benign windows (pair_new > 0) and balance positives accordingly.
    sw = np.where(y == 1, (w_pos ** 0.5) * 5.0, np.where(is_new, 10.0, 1.0))
    return sw, w_pos


def fit_model(factory, X, y, sw):
    m = factory()
    if sw is None:
        m.fit(X, y)
    else:
        if hasattr(m, 'steps'):
            step_name = m.steps[-1][0]
            try:
                m.fit(X, y, **{f'{step_name}__sample_weight': sw})
            except TypeError:
                m.fit(X, y)
        else:
            m.fit(X, y, sample_weight=sw)
    return m


def select_oof(oof_part, oof_scores, budgets=BUDGETS):
    """Select (q, k, threshold) on OOF H5-era dev data for each alert budget."""
    ben = oof_part.d.y.values == 0
    ap = average_precision_score(oof_part.d.y, oof_scores)
    picks = {}
    for budget in budgets:
        best = None
        for q in QUANTILES:
            thr = float(np.quantile(oof_scores[ben], q))
            for k in (1, 2):
                r = oof_part.judge(oof_part.apply(oof_scores > thr, k, 'ML alone'))
                key = (r['alerts_day'] <= budget, r['caught'], round(r['f1'], 4), -r['alerts_day'], ap)
                if best is None or key > best['key']:
                    best = dict(key=key, q=q, k=k, thr=thr, oof=dict(r, pr_auc=ap))
        picks[budget] = best
    return picks


def per_class_breakdown(part, flag):
    d = part.d
    out = {}
    for c, g in d[d.y == 1].assign(f=flag[d.y == 1]).groupby('cls'):
        u = g.groupby('unit').f.any()
        out[f'caught {c}'] = f'{int(u.sum())}/{len(u)}'
    for c in sorted(d.cls[d.y == 0].unique()):
        out[f'FPR {c}'] = round(float(flag[(d.cls == c).values].mean()), 4)
    out['FP_non_new'] = int((flag & (d.y.values == 0) & ~part.new).sum())
    out['FP_new'] = int((flag & (d.y.values == 0) & part.new).sum())
    return out


def main():
    t0 = time.time()
    s = h6.plan_start(CAMPAIGN)
    T.Part = h6.Part
    # Reuse train/clean/build cache (read-only) to avoid duplicating cached chunk extracts.
    load = h6.make_load(CAMPAIGN, 'H6', s, s + 4 * 3600, s + 12 * 3600, s + 14 * 3600, HERE/'clean/build', True)
    d, feats_full = load()
    f17 = [f for f in feats_full if f not in SIZE]
    f18 = f17 + ['new_obj_popularity']

    dev = d[d.split.isin(['train', 'val'])].reset_index(drop=True)
    te = h6.Part(d[d.split == 'test'])
    # Calibrate OOF thresholds on H5-era campaigns (H5, H5b, H6 < S+12h) which share the H1-H5 benign mix.
    h5_era_mask = dev.camp.isin(['H5', 'H5b', 'H6']).values
    oof_part = h6.Part(dev[h5_era_mask])

    print(f"Loaded in {time.time()-t0:.1f}s | dev={len(dev)} (y=1: {int(dev.y.sum())}) | "
          f"OOF H5-era={len(oof_part.d)} ({oof_part.days:.2f} days, units={oof_part.d[oof_part.d.y==1].unit.nunique()}) | "
          f"test={len(te.d)} ({te.days:.2f} days, units={te.d[te.d.y==1].unit.nunique()})", flush=True)

    gkf = GroupKFold(5)
    folds = list(gkf.split(dev, dev.y, dev.block))

    # Candidate Pure ML configurations: (label, model_name, features, hard_neg, factory_fn(w_pos))
    specs = [
        ('XGBoost (17f, no new_obj_pop)', 'XGBoost', f17, False,
         lambda w: XGBClassifier(max_depth=4, n_estimators=600, learning_rate=0.05, subsample=0.8,
                                 colsample_bytree=0.8, scale_pos_weight=w**0.5, n_jobs=4, random_state=SEED)),
        ('XGBoost (18f, +new_obj_pop)', 'XGBoost', f18, False,
         lambda w: XGBClassifier(max_depth=4, n_estimators=600, learning_rate=0.05, subsample=0.8,
                                 colsample_bytree=0.8, scale_pos_weight=w**0.5, n_jobs=4, random_state=SEED)),
        ('XGBoost (18f, +hard_neg)', 'XGBoost', f18, True,
         lambda w: XGBClassifier(max_depth=4, n_estimators=600, learning_rate=0.05, subsample=0.8,
                                 colsample_bytree=0.8, scale_pos_weight=1.0, n_jobs=4, random_state=SEED)),
        ('RandomForest (18f, +new_obj_pop)', 'RandomForest', f18, False,
         lambda w: RandomForestClassifier(n_estimators=300, min_samples_leaf=5, max_features=0.6,
                                          class_weight='balanced', n_jobs=4, random_state=SEED)),
        ('RandomForest (18f, +hard_neg)', 'RandomForest', f18, True,
         lambda w: RandomForestClassifier(n_estimators=300, min_samples_leaf=5, max_features=0.6,
                                          n_jobs=4, random_state=SEED)),
        ('ExtraTrees (18f, +hard_neg)', 'ExtraTrees', f18, True,
         lambda w: ExtraTreesClassifier(n_estimators=300, min_samples_leaf=5, max_features=0.6,
                                        n_jobs=4, random_state=SEED)),
        ('HistGB (18f, +new_obj_pop)', 'HistGB', f18, False,
         lambda w: HistGradientBoostingClassifier(max_depth=5, learning_rate=0.05, max_iter=300,
                                                  class_weight='balanced', random_state=SEED)),
        ('HistGB (18f, +hard_neg)', 'HistGB', f18, True,
         lambda w: HistGradientBoostingClassifier(max_depth=5, learning_rate=0.05, max_iter=300,
                                                  random_state=SEED)),
        ('LogReg (18f, +hard_neg)', 'LogReg', f18, True,
         lambda w: scaled(LogisticRegression(C=1.0, max_iter=2000, random_state=SEED))),
        ('MLP (18f, +new_obj_pop)', 'MLP', f18, False,
         lambda w: scaled(MLPClassifier(hidden_layer_sizes=(64, 32), alpha=1e-3, max_iter=200, random_state=SEED))),
    ]

    rows = []
    # Reference rules on test
    for rname, rflag in (('rule history (baseline)', te.rule), ('rule any-new (baseline)', te.new)):
        j = te.judge(rflag)
        rows.append(dict(config=rname, budget='-', k=1, q=np.nan, oof_caught=np.nan, oof_alerts_day=np.nan,
                         oof_pr_auc=np.nan, test_pr_auc=np.nan, **j, **per_class_breakdown(te, rflag)))

    for label, mname, cols, hard_neg, make_fn in specs:
        ts = time.time()
        X_dev = dev[cols].values.astype(float)
        y_dev = dev.y.values
        X_te = te.d[cols].values.astype(float)

        oof_full = np.zeros(len(dev), float)
        for tr_idx, va_idx in folds:
            sw_tr, w_tr = make_weights(dev.iloc[tr_idx], hard_neg=hard_neg)
            m_fold = fit_model(lambda: make_fn(w_tr), X_dev[tr_idx], y_dev[tr_idx], sw_tr)
            oof_full[va_idx] = T.scores(m_fold, X_dev[va_idx])

        picks = select_oof(oof_part, oof_full[h5_era_mask], budgets=BUDGETS)

        sw_all, w_all = make_weights(dev, hard_neg=hard_neg)
        model = fit_model(lambda: make_fn(w_all), X_dev, y_dev, sw_all)
        sc_te = T.scores(model, X_te)
        ap_te = average_precision_score(te.d.y, sc_te)

        # Save model bundle for standard budget (<=5/day)
        slug = label.replace(' ', '_').replace('(', '').replace(')', '').replace(',', '').replace('+', '')
        joblib.dump(dict(model=model, features=cols, hard_neg=hard_neg,
                         budgets={b: dict(thr=p['thr'], k=p['k'], q=p['q']) for b, p in picks.items()}),
                    OUT/'models'/f'{slug}.joblib', compress=3)

        for budget, p in picks.items():
            flag_te = te.apply(sc_te > p['thr'], p['k'], 'ML alone')
            j = te.judge(flag_te)
            row = dict(
                config=label,
                budget=f'<={budget:.0f}/d',
                k=p['k'],
                q=p['q'],
                oof_caught=f"{p['oof']['caught']}/{p['oof']['units']}",
                oof_alerts_day=round(p['oof']['alerts_day'], 2),
                oof_pr_auc=round(p['oof']['pr_auc'], 4),
                test_pr_auc=round(ap_te, 4),
                **j,
                **per_class_breakdown(te, flag_te),
            )
            rows.append(row)
        b5 = picks[5.0]
        f5 = te.apply(sc_te > b5['thr'], b5['k'], 'ML alone')
        j5 = te.judge(f5)
        b1 = picks[1.0]
        f1 = te.apply(sc_te > b1['thr'], b1['k'], 'ML alone')
        j1 = te.judge(f1)
        print(f"{label:34s} ({time.time()-ts:4.1f}s) | PR-AUC={ap_te:.3f} | "
              f"<=1/d(k={b1['k']}): {j1['caught']}/86@{j1['alerts_day']:.2f}/d F1={j1['f1']:.3f} | "
              f"<=5/d(k={b5['k']}): {j5['caught']}/86@{j5['alerts_day']:.2f}/d F1={j5['f1']:.3f}", flush=True)

    # Also append reference rows from train/clean/results/test.csv for one-table comparison
    clean_csv = HERE/'clean/results/test.csv'
    if clean_csv.exists():
        cdf = pd.read_csv(clean_csv).set_index(['model', 'mode'])
        for mod, mode in [('XGBoost', 'ML alone'), ('XGBoost', 'rule+ML'), ('XGBoost', 'rule+specialist'),
                          ('RandomForest', 'ML alone'), ('RandomForest', 'rule+ML'), ('RandomForest', 'rule+specialist'),
                          ('LogReg', 'rule+specialist')]:
            if (mod, mode) not in cdf.index:
                continue
            r = cdf.loc[(mod, mode)]
            rows.append(dict(
                config=f"[ref clean 17f] {mod} {mode}",
                budget='val-8h <=5/d',
                k=np.nan, q=np.nan, oof_caught='-', oof_alerts_day=np.nan, oof_pr_auc=np.nan,
                test_pr_auc=round(float(r['pr_auc']), 4) if pd.notna(r['pr_auc']) else np.nan,
                rule_missed=int(r['rule_missed']), ml_recovered=int(r['ml_recovered']),
                caught=int(r['caught']), units=int(r['units']),
                alerts_day=float(r['alerts_day']), precision=float(r['precision']),
                recall=float(r['recall']), f1=float(r['f1']),
                **{c: r[c] for c in r.index if c.startswith(('caught ', 'FPR '))},
                FP_non_new=np.nan, FP_new=np.nan,
            ))

    res = pd.DataFrame(rows)
    out_csv = OUT/'results/test_pure_ml.csv'
    res.to_csv(out_csv, index=False)
    cols_show = ['config', 'budget', 'k', 'oof_caught', 'oof_alerts_day', 'caught', 'units',
                 'alerts_day', 'precision', 'recall', 'f1', 'test_pr_auc', 'FP_non_new', 'FP_new']
    print('\n=== SUMMARY TABLE (saved to train/pure_ml/results/test_pure_ml.csv) ===')
    print(res[cols_show].round(3).to_string(index=False))


if __name__ == '__main__':
    main()
