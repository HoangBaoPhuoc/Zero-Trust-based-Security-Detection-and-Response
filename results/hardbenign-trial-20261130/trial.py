#!/usr/bin/env python3
"""TRIAL (exploratory, SUPPLEMENTARY data): how do detectors trained on DEV data behave on v8b hard-benign traffic?

Declared before scoring (30/11/2026):
  train   : DEV windows of campaign-v8-20261124T1132Z (results/uop-pilot-20261127/windows.csv.gz), c0001..c0004.
            anomaly models fit on benign windows only; XGBoost (reference) fit on all c0001..c0004 windows.
  threshold: deployable = 99th percentile of TRAIN-benign scores (flag if score > thr). No tuning on env2.
  dev test: c0005..c0007 (sanity, reproduces the pilot; burst attacks only).
  env2    : ONLY the warm-up chunks c0013/c0014 of campaign-v8-env2 (excluded from the confirmation set anyway).
            The bg chunks from c0015 on are NOT read. c0013 = history burn-in (all user-object pairs are new after the
            restore), so the main env2 numbers are on c0014; c0013 reported separately.
  unit    : (user, 5-min window) with >=1 object request, same as the pilot.
  window class (env2): attack if it holds a verified attack request (attacks-supp ledger);
            else HB:<H1..H4> if it holds a hard-benign object request (hardbenign/requests.jsonl); else bg:<scenario>.
  features: section 10 of docs/CHOT-HUONG-NGHIEN-CUU-UOP-2026-11-27.md.
"""
import importlib.util, json, sys, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import QuantileTransformer
from xgboost import XGBClassifier
warnings.filterwarnings('ignore')

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / 'ml'))
PILOT = REPO / 'results/uop-pilot-20261127'
ENV2 = REPO / 'results/campaign-v8-env2-20261129T1521Z'
OUT = Path(__file__).parent
ENV2_CHUNKS = ['c0013-campaign-v7', 'c0014-campaign-v7']


def load(name):
    spec = importlib.util.spec_from_file_location(name, PILOT / f'{name}.py')
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m


up, av = load('uop_pilot'), load('a_vs_auop')
A = av.A
UOP = ['unique_object_count', 'resp_bytes_sum', 'new_user_object_pair_count', 'uniq_obj_30m', 'uniq_vs_own_base',
       'max_popularity', 'obj_req_ratio', 'pdp_foreign_any', 'pdp_deny_count']
OWN = ['cross_owner_object_count', 'new_user_owner_pair_count', 'n_distinct_owners', 'cross_owner_ok_count', 'cross_owner_bytes']
AUOP = A + [c for c in UOP if c not in ('unique_object_count', 'new_user_object_pair_count')]
SETS = {'A': A, 'UOP': UOP, 'A+UOP': AUOP, 'A+UOP+owner': AUOP + OWN}
SINGLE = UOP


def dev_windows():
    wd = pd.read_csv(PILOT / 'windows.csv.gz')
    http = pd.read_csv(PILOT / 'http_requests.csv.gz', dtype={'code': str})
    d = wd.merge(av.a_features(http, wd), on=['user', 'win'], how='left')
    d[A] = d[A].fillna(0.0)
    d['cls'] = np.where(d.y == 1, 'attack', 'bg:' + d.scen.fillna('').astype(str))
    return d


def env2_windows():
    cache = OUT / 'env2_windows.csv.gz'
    if cache.exists():
        return pd.read_csv(cache)
    up.ROOT, up.CHUNKS = ENV2, ENV2_CHUNKS
    df = up.extract()
    up.ROOT = ENV2 / 'attacks-supp'                     # fixtures-offline.json of env2
    df = up.annotate(df)
    att = {r['request_id'] for r in map(json.loads, open(ENV2 / 'attacks-supp/adapter/requests.jsonl'))
           if r.get('verified_label') == 'attack'}
    scen, hb = {}, {}
    for r in map(json.loads, open(ENV2 / 'bg/background.jsonl')):
        if 'request_id' in r:
            scen[r['request_id']] = r.get('scenario')
    for r in map(json.loads, open(ENV2 / 'hardbenign/requests.jsonl')):
        scen[r['request_id']] = r.get('scenario'); hb[r['request_id']] = r.get('scenario')
    df['y'] = df.rid.isin(att).astype(int); df['scen'] = df.rid.map(scen); df['hb'] = df.rid.map(hb)
    print('object requests', len(df), '| attack', int(df.y.sum()), '| hard-benign', int(df.hb.notna().sum()),
          '| no user', int(df.user.isna().sum()), file=sys.stderr)
    df = df[df.user.notna()].reset_index(drop=True)
    wd = up.windows(df)
    hbw = df[df.hb.notna()].groupby(['user', 'win']).hb.agg(lambda s: s.mode().iloc[0]).rename('hb_scen').reset_index()
    wd = wd.merge(hbw, on=['user', 'win'], how='left')
    wd['y'] = (wd.n_attack > 0).astype(int)
    wd['cls'] = np.where(wd.y == 1, 'attack', np.where(wd.hb_scen.notna(), 'HB:' + wd.hb_scen.fillna(''),
                                                       'bg:' + wd.scen.fillna('').astype(str)))
    av.ROOT, av.CHUNKS, av.OUT = ENV2, ENV2_CHUNKS, OUT  # caches env2 http_requests.csv.gz in OUT, not in the pilot dir
    http = av.http_events()
    wd = wd.merge(av.a_features(http, wd), on=['user', 'win'], how='left')
    wd[A] = wd[A].fillna(0.0)
    wd.to_csv(cache, index=False)
    return wd


def main():
    dev, e2 = dev_windows(), env2_windows()
    tr_all = dev[dev.chunk.isin(up.TRAIN)]; tr = tr_all[tr_all.y == 0]
    parts = {'dev c0005-07': dev[~dev.chunk.isin(up.TRAIN)].reset_index(drop=True),
             'env2 c0013 (burn-in)': e2[e2.chunk == ENV2_CHUNKS[0]].reset_index(drop=True),
             'env2 c0014': e2[e2.chunk == ENV2_CHUNKS[1]].reset_index(drop=True)}
    for k, p in parts.items():
        print(f'{k}: {len(p)} windows | ' + ', '.join(f'{c}={n}' for c, n in p.cls.value_counts().sort_index().items()))
    print(f'train: {len(tr)} benign windows ({len(tr_all)} incl. {int(tr_all.y.sum())} attack)\n')

    scorers = {}
    scorers['RULE pdp_foreign'] = (lambda d: d.pdp_foreign_any.values.astype(float), tr.pdp_foreign_any.values.astype(float))
    for f in SINGLE:
        scorers['single ' + f] = ((lambda f: lambda d: d[f].astype(float).values)(f), tr[f].astype(float).values)
    rng = np.random.RandomState(0)
    for sn, cols in SETS.items():
        qt = QuantileTransformer(n_quantiles=200, output_distribution='uniform').fit(tr[cols])
        a_ = qt.transform(tr[cols]); sub = rng.choice(len(a_), min(len(a_), 20000), replace=False)
        for mn, m in {'IForest': IsolationForest(n_estimators=300, random_state=0).fit(a_),
                      'LOF': LocalOutlierFactor(n_neighbors=35, novelty=True).fit(a_[sub]),
                      'OCSVM': OneClassSVM(nu=0.01, gamma='scale').fit(a_[sub])}.items():
            scorers[f'{sn} {mn}'] = ((lambda m, qt, cols: lambda d: -m.score_samples(qt.transform(d[cols])))(m, qt, cols),
                                     -m.score_samples(a_))
        xgb = XGBClassifier(n_estimators=300, max_depth=3, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8,
                            scale_pos_weight=max(1.0, (tr_all.y == 0).sum() / max(1, tr_all.y.sum())),
                            random_state=0, n_jobs=4, eval_metric='aucpr').fit(tr_all[cols], tr_all.y)
        scorers[f'{sn} XGBoost(sup)'] = ((lambda x, cols: lambda d: x.predict_proba(d[cols])[:, 1])(xgb, cols),
                                         xgb.predict_proba(tr[cols])[:, 1])

    rows = []
    for name, (fn, s_tr) in scorers.items():
        thr = np.quantile(s_tr, .99)
        r = dict(method=name)
        for pk, p in parts.items():
            flag = fn(p) > thr
            for c in sorted(p.cls.unique()):
                m = (p.cls == c).values
                r[f'{pk}|{c}'] = float(flag[m].mean())
        rows.append(r)
    res = pd.DataFrame(rows)
    res.to_csv(OUT / 'results.csv', index=False)

    # compact views: flag rate (= recall for 'attack', = FPR otherwise) per class
    pd.set_option('display.width', 250); pd.set_option('display.max_columns', 50)
    for pk in parts:
        cols = [c for c in res.columns if c.startswith(pk + '|')]
        v = res[['method'] + cols].rename(columns={c: c.split('|')[1] for c in cols})
        print(f'=== {pk}: flag rate per window class (attack = recall, others = FPR) ===')
        print(v.round(3).to_string(index=False) + '\n')

    # why: hard-benign vs attack feature means
    feats = ['unique_object_count', 'new_user_object_pair_count', 'uniq_obj_30m', 'max_popularity', 'pdp_foreign_any',
             'A_n_obj', 'A_n_obj_new', 'A_n_req']
    print('=== feature means by class (env2 c0014 | dev attacks) ===')
    print(pd.concat([parts['env2 c0014'].groupby('cls')[feats].mean(),
                     parts['dev c0005-07'][parts['dev c0005-07'].y == 1][feats].mean().rename('dev attack').to_frame().T]
                    ).round(2).to_string())


if __name__ == '__main__':
    main()
