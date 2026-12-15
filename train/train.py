#!/usr/bin/env python3
"""Clean training pipeline for BOLA detection.

  python train/train.py tune    # try many settings, judge on VALIDATION only, save the best model of each family
  python train/train.py test    # open the TEST set once with the saved models

Input : ml-dataset/kltn-merged-20261215.csv.gz (one row = one user, one 5-minute window)
Split : 60% train / 20% validation / 20% test, by 2-hour block (no near-duplicate windows across sets), stratified by type
Goal  : catch as many attack units as possible with at most MAX_ALERTS false alerts per day
"""
import itertools, sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.neighbors import LocalOutlierFactor
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sklearn.svm import SVC, OneClassSVM
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT/'ml-dataset/kltn-merged-20261215.csv.gz'
HERE = ROOT/'train'
META = ['camp', 'user', 't0', 'win', 'block', 'unit', 'cls', 'y', 'split', 'new_user_object_pair_count', 'new_obj_popularity']
MAX_ALERTS, COOLDOWN, SEED = 5.0, 900, 0


def load():
    d = pd.read_csv(DATA).drop(columns=['split'])
    features = [c for c in d.columns if c not in META] + [c for c in ('new_user_object_pair_count',) if c in d.columns]
    grp = pd.factorize(d.block)[0]
    fold = np.zeros(len(d), int)
    for n, (_, idx) in enumerate(StratifiedGroupKFold(5, shuffle=True, random_state=SEED).split(d, d.cls, grp)):
        fold[idx] = n
    d['split'] = np.where(fold == 0, 'test', np.where(fold == 1, 'val', 'train'))
    return d, features


def scaled(m):
    log = FunctionTransformer(np.log1p)
    return make_pipeline(FunctionTransformer(np.clip, kw_args=dict(a_min=0, a_max=None)), log, StandardScaler(), m)


def grid(**kw):
    return [dict(zip(kw, v)) for v in itertools.product(*kw.values())]


# name: (factory(params, pos_weight), settings to try, learns from benign only, max benign rows)
MODELS = {
    'RandomForest': (lambda p, w: RandomForestClassifier(n_estimators=300, class_weight='balanced', n_jobs=4, random_state=SEED, **p),
                     grid(min_samples_leaf=[1, 5, 20], max_features=['sqrt', .6]), False, None),
    'ExtraTrees': (lambda p, w: ExtraTreesClassifier(n_estimators=300, class_weight='balanced', n_jobs=4, random_state=SEED, **p),
                   grid(min_samples_leaf=[1, 5, 20], max_features=['sqrt', .6]), False, None),
    'XGBoost': (lambda p, w: XGBClassifier(subsample=.8, colsample_bytree=.8, n_jobs=4, random_state=SEED, scale_pos_weight=w ** p.pop('wpow'), **p),
                grid(max_depth=[2, 4, 6], n_estimators=[300, 800], learning_rate=[.05], wpow=[.5, 1]), False, None),
    'HistGB': (lambda p, w: HistGradientBoostingClassifier(random_state=SEED, class_weight='balanced', **p),
               grid(max_depth=[3, 6], learning_rate=[.02, .1], max_iter=[200]), False, None),
    'LogReg': (lambda p, w: scaled(LogisticRegression(max_iter=5000, class_weight='balanced', **p)), grid(C=[.01, .1, 1, 10]), False, None),
    'MLP': (lambda p, w: scaled(MLPClassifier(max_iter=200, early_stopping=False, random_state=SEED, **p)),
            grid(hidden_layer_sizes=[(32, 16), (64, 32)], alpha=[1e-3, 1e-2]), False, None),
    'SVM': (lambda p, w: scaled(SVC(class_weight='balanced', **p)), grid(C=[.3, 3], gamma=['scale', .1]), False, 15000),
    'IsolationForest': (lambda p, w: IsolationForest(n_estimators=300, random_state=SEED, n_jobs=4, **p),
                        grid(max_samples=[256, 4096], max_features=[.5, 1.0]), True, None),
    'LOF': (lambda p, w: scaled(LocalOutlierFactor(novelty=True, **p)), grid(n_neighbors=[20, 35, 100]), True, 20000),
    'OneClassSVM': (lambda p, w: scaled(OneClassSVM(**p)), grid(nu=[.01, .05], gamma=['scale', .1]), True, 15000),
}


def scores(model, X):
    if hasattr(model, 'predict_proba'):
        return model.predict_proba(X)[:, 1]
    if hasattr(model, 'decision_function') and not isinstance(model[-1] if hasattr(model, 'steps') else model, (IsolationForest, LocalOutlierFactor, OneClassSVM)):
        return model.decision_function(X)
    return -model.score_samples(X)


class Part:
    """One split (validation or test) with everything needed to judge a detector."""
    def __init__(self, d):
        self.d = d.reset_index(drop=True)
        d = self.d
        self.new = (d.new_user_object_pair_count > 0).values
        self.rule = self.new & (d.new_obj_popularity >= 1).values
        self.days = d.block.nunique() * 2 / 24
        self.order = d.sort_values(['camp', 'user', 'win']).index.values
        s = d.loc[self.order]
        self.follows = ((s.camp == s.camp.shift()) & (s.user == s.user.shift()) & (s.win - s.win.shift() == 1)).values

    def apply(self, flag, k, mode):
        if k == 2:
            a = flag[self.order]
            flag = np.zeros(len(flag), bool)
            flag[self.order] = a & np.r_[False, a[:-1]] & self.follows
        return flag if mode == 'ML alone' else self.rule | (self.new & ~self.rule & flag)

    def judge(self, flag):
        d = self.d
        alerts = 0
        for _, t in d[(d.y == 0) & flag].sort_values('t0').groupby(['camp', 'user']).t0:
            last = -np.inf
            for x in t.values:
                if x - last >= COOLDOWN:
                    alerts, last = alerts + 1, x
        hit = pd.Series(flag[d.y == 1]).groupby(d.unit[d.y == 1].values).any()
        tp, fp = int((flag & (d.y == 1)).sum()), int((flag & (d.y == 0)).sum())
        prec, rec = tp / max(1, tp + fp), tp / max(1, int(d.y.sum()))
        by_rule = pd.Series(self.rule[d.y == 1]).groupby(d.unit[d.y == 1].values).any()
        return dict(rule_missed=int((~by_rule).sum()), ml_recovered=int((hit & ~by_rule).sum()),
                    caught=int(hit.sum()), units=len(hit), alerts_day=alerts / self.days, precision=prec, recall=rec,
                    f1=2 * prec * rec / max(1e-9, prec + rec))


def tune():
    d, feats = load()
    tr, va = d[d.split == 'train'], Part(d[d.split == 'val'])
    print(d.groupby(['split', 'y']).size().unstack(0).to_string(), flush=True)
    rng = np.random.default_rng(SEED)
    best, trace = {}, []
    for name, (make, settings, benign_only, cap) in MODELS.items():
        ben, att = tr.index[tr.y == 0].values, tr.index[tr.y == 1].values
        if cap and len(ben) > cap:
            ben = rng.choice(ben, cap, replace=False)
        idx = ben if benign_only else np.r_[ben, att]
        X, y = d.loc[idx, feats].values.astype(float), d.loc[idx, 'y'].values
        for n, params in enumerate(settings, 1):
            m = make(dict(params), (y == 0).sum() / max(1, y.sum()))
            m.fit(X) if benign_only else m.fit(X, y)
            s = scores(m, va.d[feats].values.astype(float))
            ap = average_precision_score(va.d.y, s)
            for q in (.99, .995, .999, .9995, .9999):
                thr = float(np.quantile(s[va.d.y == 0], q))
                for k in (1, 2):
                    for mode in ('ML alone', 'rule+ML'):
                        r = va.judge(va.apply(s > thr, k, mode))
                        # rank: within the alert budget first, then attacks caught, F1, fewer alerts
                        key = (r['alerts_day'] <= MAX_ALERTS, r['caught'], round(r['f1'], 4), -r['alerts_day'], ap)
                        if (name, mode) not in best or key > best[name, mode]['key']:
                            best[name, mode] = dict(key=key, params=params, thr=thr, k=k, val=dict(r, pr_auc=ap))
            b = best[name, 'rule+ML']['val']
            trace.append(dict(model=name, step=n, params=str(params), pr_auc=ap))
            print(f"{name:16s} try {n}/{len(settings)} {params}  PR-AUC={ap:.3f}  best rule+ML so far: {b['caught']}/{b['units']} alerts/day={b['alerts_day']:.1f}", flush=True)
        for mode in ('ML alone', 'rule+ML'):
            p = best[name, mode]
            m = make(dict(p['params']), (y == 0).sum() / max(1, y.sum()))
            m.fit(X) if benign_only else m.fit(X, y)
            joblib.dump(dict(model=m, features=feats, threshold=p['thr'], k=p['k'], mode=mode, params=p['params']),
                        HERE/'models'/f"{name}-{mode.replace(' ', '_').replace('+', '_')}.joblib", compress=3)
    gap = lambda x: ((x.new_user_object_pair_count > 0) & ~(x.new_obj_popularity >= 1)).values
    part = tr[gap(tr)]
    X, y = part[feats].values.astype(float), part.y.values
    vgap = gap(va.d)
    print(f'specialist: {len(part)} train windows where the rule is blind, {int(y.sum())} of them attacks', flush=True)
    for name, (make, settings, benign_only, cap) in MODELS.items():
        if benign_only or y.sum() < 10:
            continue
        for params in settings:
            m = make(dict(params), (y == 0).sum() / max(1, y.sum())).fit(X, y)
            sc = scores(m, va.d[feats].values.astype(float))
            ap = average_precision_score(va.d.y[vgap], sc[vgap]) if va.d.y[vgap].sum() else 0.0
            for q in (.5, .8, .9, .95, .99, .999):
                thr = float(np.quantile(sc[vgap & (va.d.y.values == 0)], q))
                for k in (1, 2):
                    r = va.judge(va.apply((sc > thr) & vgap, k, 'rule+specialist'))
                    key = (r['alerts_day'] <= MAX_ALERTS, r['caught'], round(r['f1'], 4), -r['alerts_day'], ap)
                    if (name, 'rule+specialist') not in best or key > best[name, 'rule+specialist']['key']:
                        best[name, 'rule+specialist'] = dict(key=key, params=params, thr=thr, k=k, val=dict(r, pr_auc=ap), model=m)
        b = best[name, 'rule+specialist']
        print(f"specialist {name:16s} recovered {b['val']['ml_recovered']}/{b['val']['rule_missed']} missed units, alerts/day={b['val']['alerts_day']:.1f}", flush=True)
        joblib.dump(dict(model=b['model'], features=feats, threshold=b['thr'], k=b['k'], mode='rule+specialist', params=b['params'], only_gap=True),
                    HERE/'models'/f'{name}-rule_specialist.joblib', compress=3)
    pd.DataFrame(trace).to_csv(HERE/'results/tuning_trace.csv', index=False)
    t = pd.DataFrame([dict(model=n, mode=mo, k=b['k'], params=str(b['params']), **b['val']) for (n, mo), b in best.items()])
    t.to_csv(HERE/'results/validation.csv', index=False)
    print('\nVALIDATION (rule history:', va.judge(va.rule), ')\n' + t.sort_values(['mode', 'caught', 'f1'], ascending=[True, False, False]).round(3).to_string(index=False))


def test():
    if (HERE/'results/test.csv').exists():
        sys.exit('test was already opened: train/results/test.csv')
    d, feats = load()
    te = Part(d[d.split == 'test'])
    rows = []
    def add(model, mode, flag):
        r = dict(model=model, mode=mode, **te.judge(flag))
        for c, g in te.d[te.d.y == 1].assign(f=flag[te.d.y == 1]).groupby(['cls']):
            u = g.groupby('unit').f.any(); r[f'caught {c[0] if isinstance(c, tuple) else c}'] = f'{int(u.sum())}/{len(u)}'
        for c in sorted(te.d.cls[te.d.y == 0].unique()):
            r[f'FPR {c}'] = round(float(flag[(te.d.cls == c).values].mean()), 4)
        rows.append(r)
    add('rule history', 'rule', te.rule)
    add('rule any-new', 'rule', te.new)
    for f in sorted((HERE/'models').glob('*.joblib')):
        a = joblib.load(f)
        s = scores(a['model'], te.d[a['features']].values.astype(float))
        flag = s > a['threshold']
        if a.get('only_gap'):
            flag &= te.new & ~te.rule
        add(f.stem.rsplit('-', 1)[0], a['mode'], te.apply(flag, a['k'], a['mode']))
        rows[-1]['pr_auc'] = average_precision_score(te.d.y, s)
    t = pd.DataFrame(rows); t.to_csv(HERE/'results/test.csv', index=False)
    print(t.set_index(['mode', 'model']).T.to_string())


if __name__ == '__main__':
    dict(tune=tune, test=test)[sys.argv[1]]()
