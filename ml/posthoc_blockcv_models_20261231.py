# POST-HOC 31/12/2026: more models under the protocol of ml/posthoc_pooled_blockcv_xgb_20261223.py (plan: results/sosanh-mohinh-20261231/KE-HOACH.md).
# Run from repo root: ~/ml-venv/bin/python ml/posthoc_blockcv_models_20261231.py run|summary
import sys, io, contextlib, json, os, warnings; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']; warnings.filterwarnings('ignore')
import numpy as np, pandas as pd, joblib
from pathlib import Path
from scipy.stats import binomtest
from sklearn.metrics import average_precision_score as AP
from sklearn.model_selection import GroupKFold, StratifiedGroupKFold
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler, FunctionTransformer
import h7, h6, train as T
O = h7.R/'results/sosanh-mohinh-20261231'; BUDGET = 2.0
def log1p0(x): return np.log1p(np.clip(x, 0, None))
def scaled(m): return make_pipeline(FunctionTransformer(log1p0), StandardScaler(), m)
MODELS = dict(
    HistGB=lambda: HistGradientBoostingClassifier(max_depth=6, learning_rate=.05, max_iter=200, random_state=0),
    ExtraTrees=lambda: ExtraTreesClassifier(200, min_samples_leaf=5, n_jobs=2, random_state=0),
    DecisionTree=lambda: DecisionTreeClassifier(max_depth=6, min_samples_leaf=20, class_weight='balanced', random_state=0),
    LogReg=lambda: scaled(LogisticRegression(C=1, class_weight='balanced', max_iter=500)),
    MLP=lambda: scaled(MLPClassifier((32, 16), alpha=1e-3, max_iter=200, random_state=0)),
    IsolationForest=lambda: IsolationForest(n_estimators=200, n_jobs=2, random_state=0))
def data():
    with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
    H7DIR = h7.R/'results/campaign-h7-20261222T0133Z'
    a, _ = h6.camp_windows(h7.H6DIR.resolve(), 'H6', h6.plan_start(h7.H6DIR), h7.R/'train/clean/build')
    b, _ = h6.camp_windows(H7DIR.resolve(), 'H7', h6.plan_start(H7DIR), h7.R/'results/pooled-20261223/h7build')
    F = [c for c in feats if c not in h7.DROP and c != 'A_pct_5xx'] + ['new_obj_popularity']
    cols = [c for c in old.columns if c in a.columns and c in b.columns and c != 'split']
    return pd.concat([old[cols], a[cols], b[cols]]).reset_index(drop=True), F
def one(D, F, name, fold):
    un = name == 'IsolationForest'
    def fit(d):
        X, y = d[F].values.astype(float), d.y.values; return MODELS[name]().fit(X[y == 0]) if un else MODELS[name]().fit(X, y)
    sc = lambda m, d: -m.score_samples(d[F].values.astype(float)) if un else m.predict_proba(d[F].values.astype(float))[:, 1]
    bl = D.groupby('block').agg(camp=('camp', 'first'), att=('y', 'max')); bl['idx'] = bl.index.str.rsplit('_', n=1).str[1].astype(int)
    folds = list(StratifiedGroupKFold(5, shuffle=True, random_state=0).split(bl, (bl.camp + '_' + bl.att.astype(str)).values, bl.index))
    tb = set(bl.index[folds[fold][1]]); q0 = bl.loc[list(tb)]
    near = {f'{c}_{i + d}' for c, i in zip(q0.camp, q0.idx) for d in (-1, 1)}
    tr = D[~D.block.isin(tb | near)].reset_index(drop=True); te = h6.Part(D[D.block.isin(tb)])
    p = h6.Part(tr); best = None; oof = np.zeros(len(tr))
    for a, b in GroupKFold(4).split(tr, tr.y, tr.block): oof[b] = sc(fit(tr.iloc[a]), tr.iloc[b])
    for q in (.99, .995, .998, .999, .9995, .9998, .9999, .99995):
        thr = float(np.quantile(oof[p.d.y.values == 0], q))
        for k in (1, 2):
            r = p.judge(p.apply(oof > thr, k, 'ML alone')); key = (r['alerts_day'] <= BUDGET, r['caught'], -r['alerts_day'])
            if best is None or key > best[0]: best = (key, thr, k, r)
    _, thr, k, ri = best; s = sc(fit(tr), te.d); f = te.apply(s > thr, k, 'ML alone'); r = te.judge(f)
    te.d.assign(score=s, flag=f)[['camp', 'user', 't0', 'block', 'unit', 'cls', 'y', 'score', 'flag']].to_csv(O/f'{name}-fold{fold}.csv.gz', index=False)
    res = dict(model=name, fold=fold, k=k, thr=thr, inner=f"{ri['caught']}/{ri['units']} @{ri['alerts_day']:.2f}", budget_ok=bool(best[0][0]), caught=int(r['caught']), units=int(r['units']), fa=round(float(r['alerts_day']), 2))
    (O/f'{name}-fold{fold}.json').write_text(json.dumps(res)); print(res, flush=True)
def summary():
    src = {'XGBoost': str(h7.R/'results/blockcv-20261223/xgb-fold{}-b2.csv.gz'), 'RandomForest': str(h7.R/'results/rf-sosanh-20261226/rf-fold{}-b2.csv.gz'), **{m: str(O/(m + '-fold{}.csv.gz')) for m in MODELS}}
    K = ['camp', 'user', 't0', 'block', 'y', 'fold']; hits, rows, ref = {}, [], None
    for m, p in src.items():
        d = pd.concat([pd.read_csv(p.format(i)).assign(fold=i) for i in range(5)], ignore_index=True)
        if ref is None: ref = d[K]
        assert ref.equals(d[K]), m + ': windows or folds differ'
        al = 0
        for _, t in d[(d.y == 0) & d.flag].sort_values('t0').groupby(['camp', 'user']).t0:
            last = -np.inf
            for x in t.values:
                if x - last >= T.COOLDOWN: al, last = al + 1, x
        days = sum(h6.covered_days(g) for _, g in d.groupby('block')); at = d[d.y == 1]; h = hits[m] = at.groupby('unit').flag.any()
        tp, fp = int(at.flag.sum()), int((d.flag & (d.y == 0)).sum()); pr, rc = tp/max(1, tp + fp), tp/len(at)
        rows.append(dict(model=m, caught=int(h.sum()), units=len(h), pct=round(100*h.mean(), 1), alerts=al, fa_day=round(al/days, 2), precision=round(pr, 3), recall=round(rc, 3), f1=round(2*pr*rc/max(1e-9, pr + rc), 3),
                         pr_auc=round(np.mean([AP(g.y, g.score) for _, g in d.groupby('fold')]), 3), **{c.split(':')[1]: f"{int(g.groupby('unit').flag.any().sum())}/{g.unit.nunique()}" for c, g in at.groupby('cls')}))
    t = pd.DataFrame(rows); a = hits['XGBoost']
    t['only_xgb'] = [int((a & ~hits[m]).sum()) for m in t.model]; t['only_model'] = [int((~a & hits[m]).sum()) for m in t.model]
    t['mcnemar_p'] = [binomtest(x, x + z).pvalue if x + z else 1. for x, z in zip(t.only_xgb, t.only_model)]
    o = t.index[t.model != 'XGBoost'][np.argsort(t.mcnemar_p[t.model != 'XGBoost'].values)]; run = 0
    for i, j in enumerate(o): run = max(run, min(1, (len(o) - i)*t.mcnemar_p[j])); t.loc[j, 'p_holm'] = run
    t.to_csv(O/'tong-hop.csv', index=False); print(t.to_string(index=False))
if __name__ == '__main__':
    if sys.argv[1] == 'summary': summary()
    else:
        D, F = data(); assert len(D) == 292977 and len(F) == 16, (len(D), F)
        joblib.Parallel(n_jobs=4)(joblib.delayed(one)(D, F, m, f) for m in MODELS for f in range(5) if not (O/f'{m}-fold{f}.json').exists())
        summary()
