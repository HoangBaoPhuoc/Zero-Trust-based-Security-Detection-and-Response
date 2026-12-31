# EXPLORATORY 22/12/2026, numbers for report v6. Real logs only (merged-20261215 + H6), no H7. 17 clean features (no response size, no response time).
# usage: ... criteria | models <name> | explain   -> results/report-v6-20261222/
import sys, io, contextlib, json, warnings; sys.dont_write_bytecode = True; sys.path[:0] = ['train', 'ml']; warnings.filterwarnings('ignore')
import numpy as np, pandas as pd
from sklearn.metrics import average_precision_score as AP
from sklearn.model_selection import GroupKFold
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler, FunctionTransformer
import h7, h6, train as T, uop_v8 as u
CAMP0 = u.CAMPAIGN
O = h7.R/'results/report-v6-20261222'; H = 3600
with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
F = [c for c in feats if c not in h7.DROP] + ['new_obj_popularity']; A = [c for c in F if c.startswith('A_')]
S = h6.plan_start(h7.H6DIR); wd, first = h6.camp_windows(h7.H6DIR.resolve(), 'H6', S, h7.R/'train/clean/build')
cols = [c for c in old.columns if c in wd.columns and c != 'split']
D = pd.concat([old[cols], wd[first < S + 8*H][cols]]).reset_index(drop=True); P = h6.Part(wd[first >= S + 10*H]); te = P.d; y = te.y.values
X = lambda d, f: d[f].values.astype(float)
def r1(s, d, m=None):                      # window recall at FPR 1%, threshold read on the benign test windows
    yy = d.y.values == 1; f = s > np.quantile(s[~yy], .99); k = yy if m is None else yy & m; return round(float(f[k].mean()), 3)
def delta(s1, s0, d, n=300):               # paired bootstrap over blocks (user, hour) for benign, units for attacks
    yy = d.y.values; g = np.where(yy == 1, d.unit.astype(str), d.user.astype(str) + '|' + (d.t0 // 3600).astype(int).astype(str))
    ids = {k: v for k, v in pd.Series(np.arange(len(d))).groupby(g).indices.items()}; at = [v for k, v in ids.items() if yy[v[0]] == 1]; be = [v for k, v in ids.items() if yy[v[0]] == 0]
    rng = np.random.default_rng(0); o = []
    for _ in range(n):
        i = np.concatenate([at[j] for j in rng.integers(len(at), size=len(at))] + [be[j] for j in rng.integers(len(be), size=len(be))]); o.append(AP(yy[i], s1[i]) - AP(yy[i], s0[i]))
    return [round(float(AP(yy, s1) - AP(yy, s0)), 3), *[round(float(q), 3) for q in np.quantile(o, [.025, .975])]]
def out(n, d): (O/f'{n}.json').write_text(json.dumps(d, indent=1)); print(n, json.dumps(d), flush=True)
if sys.argv[1] == 'criteria':
    b = 1796277240  # first benign test window in results/uop-v8-analysis/final/test_windows_scores.csv.gz
    e = old[old.camp == 'env2']; ho = e.cls.isin(['attack:slow', 'attack:interleave']); tr = e[(e.t0 < b) & ~ho]; t2 = e[ho | ((e.t0 >= b) & (e.y == 0))]
    res = {}
    for n, a, d in (('env2_original_split', tr, t2), ('H6', D, te)):
        s = {k: h7.model(a.y.values).fit(X(a, f), a.y.values).predict_proba(X(d, f))[:, 1] for k, f in (('A', A), ('all', F))}; c = d.cls.values
        res[n] = dict(train_attack=int(a.y.sum()), test_attack=int(d.y.sum()), test_benign=int((d.y == 0).sum()), recall_fpr1_A=r1(s['A'], d), recall_fpr1_all=r1(s['all'], d), by_type={k: r1(s['all'], d, c == k) for k in sorted(set(c[d.y.values == 1]))},
                      prauc_A=round(AP(d.y, s['A']), 3), prauc_all=round(AP(d.y, s['all']), 3), delta_prauc=delta(s['all'], s['A'], d))
    out('criteria', dict(n_features=len(F), F=F, A=A, **res))
elif sys.argv[1] == 'models':
    sg = lambda: make_pipeline(FunctionTransformer(lambda x: np.log1p(np.clip(x, 0, None))), StandardScaler(), LogisticRegression(C=1, class_weight='balanced', max_iter=500))
    M = dict(XGBoost=lambda yy: h7.model(yy), RandomForest=lambda yy: RandomForestClassifier(200, min_samples_leaf=5, n_jobs=2, random_state=0), ExtraTrees=lambda yy: ExtraTreesClassifier(200, min_samples_leaf=5, n_jobs=2, random_state=0),
             HistGB=lambda yy: HistGradientBoostingClassifier(max_depth=6, learning_rate=.05, max_iter=200, random_state=0), LogReg=lambda yy: sg(), IsolationForest=lambda yy: IsolationForest(n_estimators=200, n_jobs=2, random_state=0))
    n = sys.argv[2]; mk = M[n]; un = n == 'IsolationForest'
    def fit(d): i = d.y.values == 0 if un else slice(None); m = mk(d.y.values); return m.fit(X(d, F)[i]) if un else m.fit(X(d, F), d.y.values)
    sc = lambda m, d: -m.score_samples(X(d, F)) if un else m.predict_proba(X(d, F))[:, 1]
    oof = np.zeros(len(D))
    for a, b in GroupKFold(5).split(D, D.y, D.block): oof[b] = sc(fit(D.iloc[a]), D.iloc[b])
    era = D.camp.isin(['H5', 'H5b', 'H6']).values; p = h6.Part(D[era]); s = oof[era]; best = None
    for q in (.99, .995, .998, .999, .9995, .9998, .9999):
        thr = float(np.quantile(s[p.d.y.values == 0], q))
        for k in (1, 2):
            r = p.judge(p.apply(s > thr, k, 'ML alone')); key = (r['alerts_day'] <= 5, r['caught'], round(r['f1'], 4), -r['alerts_day'])
            if best is None or key > best[0]: best = (key, thr, k)
    s = sc(fit(D), te); f = P.apply(s > best[1], best[2], 'ML alone'); r = P.judge(f)
    out('model-' + n, dict(caught=r['caught'], units=r['units'], fa=round(r['alerts_day'], 2), precision=round(r['precision'], 3), recall=round(r['recall'], 3), f1=round(r['f1'], 3), prauc=round(AP(y, s), 3), recall_fpr1=r1(s, te), dev_ok=bool(best[0][0])))
else:
    import xgboost as xgb
    m = h7.model(D.y.values).fit(X(D, F), D.y.values); c = m.get_booster().predict(xgb.DMatrix(X(te, F)[y == 1]), pred_contribs=True)[:, :-1]
    imp = dict(sorted(zip(F, np.abs(c).mean(0).round(2).tolist()), key=lambda z: -z[1])); neg = []
    for i in range(10): yy = np.random.default_rng(i).permutation(D.y.values); neg.append(float(AP(y, h7.model(yy).fit(X(D, F), yy).predict_proba(X(te, F))[:, 1])))
    out('explain', dict(shap=imp, base_rate=round(float(y.mean()), 4), prauc_true=round(float(AP(y, m.predict_proba(X(te, F))[:, 1])), 3), negative_control=dict(median=round(float(np.median(neg)), 4), min=round(min(neg), 4), max=round(max(neg), 4)), windows=dict(train=len(D), train_attack=int(D.y.sum()), train_units=int(D[D.y == 1].groupby('camp').unit.nunique().sum()), test=len(te), test_attack=int(y.sum())), test_cls=te.cls.value_counts().to_dict()))
