#!/usr/bin/env python3
"""PILOT (dev): group A (HTTP features, proposal definition = ml/features_v2.FEATURES_A) vs A + UOP.

Same slice/split/unit as uop_pilot.py (campaign-v8-20261124T1132Z c0001..c0007 = DEV data, burst only):
  unit  : (user, 5-min window) with >=1 object request  -> identical rows to windows.csv.gz
  A     : fv.window_features over ALL Envoy requests of that user in the window (one row per request id,
          user joined from the OPA row that carries the token). n_obj_new is causal per user.
  UOP_LOG : UOP extras computable from ZT logs + identity only (no fixture ownership)
  UOP_OWN : + fixture-ownership features (reference / upper bound: needs ownership data the PDP lacks)
  models: anomaly (IForest, LOF, OCSVM; fit on benign train) and supervised XGBoost (proposal's model;
          trained on c0001..c0004 incl. burst attacks, tested on c0005..c0007)
"""
import base64, collections, gzip, json, sys, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import QuantileTransformer
from sklearn.metrics import roc_auc_score, average_precision_score
from xgboost import XGBClassifier
warnings.filterwarnings('ignore')
REPO = Path('/home/usr_23520414_gm_uit_edu_vn/KLTN/Zero-Trust-based-Security-Detection-and-Response')
sys.path.insert(0, str(REPO / 'ml'))
import features_v2 as fv

ROOT = REPO / 'results/campaign-v8-20261124T1132Z'
OUT = Path(__file__).parent
CHUNKS = [f'c000{i}-campaign-v7' for i in range(1, 8)]
TRAIN = set(CHUNKS[:4])
W = 300


def lines(path):
    for line in gzip.open(path, 'rt'):
        r = json.loads(line)
        yield json.loads(r['line']) if isinstance(r.get('line'), str) else r


def user_of(h):
    try:
        p = h.get('x-access-token', '').split('.')[1]; p += '=' * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p)).get('preferred_username')
    except Exception:
        return None


def http_events():
    cache = OUT / 'http_requests.csv.gz'
    if cache.exists():
        return pd.read_csv(cache, dtype={'code': str})
    rows = []
    for c in CHUNKS:
        d = ROOT / 'bg' / 'raw' / c
        users = {}
        for l in lines(d / 'opa.jsonl.gz'):
            h = ((((l.get('input') or {}).get('attributes') or {}).get('request') or {}).get('http') or {}).get('headers')
            if h and h.get('x-request-id'):
                u = user_of(h)
                if u:
                    users[h['x-request-id']] = u
        req = {}
        for l in lines(d / 'envoy.jsonl.gz'):     # ~5 hops per request: keep the outermost (largest response_time)
            t = l.get('trace_id')
            if not t or t not in users:
                continue
            rt = float(l.get('response_time') or 0)
            if t not in req or rt > req[t]['rt']:
                req[t] = dict(req_id=t, user=users[t], ts=pd.Timestamp(l['timestamp']).timestamp(), method=l.get('method'),
                              path=l.get('path'), code=str(l.get('response_code')), bytes=float(l.get('bytes_sent') or 0),
                              rt=rt, chunk=c)
        rows += req.values()
        print('chunk', c, 'http requests with user', len(req), file=sys.stderr)
    df = pd.DataFrame(rows).sort_values('ts').reset_index(drop=True)
    df.to_csv(cache, index=False)
    return df


def a_features(http, units):
    """A features for exactly the (user, win) units of the UOP window table."""
    http = http.copy(); http['win'] = (http.ts // W).astype(int)
    want = set(zip(units.user, units.win))
    obj_first = collections.defaultdict(dict)   # user -> obj -> first ts (causal, per entity)
    out = {}
    for (u, w), g in http.groupby(['user', 'win'], sort=True):
        evs = [dict(req_id=r.req_id, code=r.code, path=r.path, method=r.method, ts=r.ts, bytes=r.bytes, rt=r.rt,
                    objs=fv.object_ids(r.path), stream='envoy', src=None, dst=None, decision=None, acr=None, posture=None)
               for r in g.itertuples()]
        of = obj_first[u]
        if (u, w) in want:
            f = fv.window_features(evs, w * W, of, {})
            out[(u, w)] = {k: f[k] for k in fv.FEATURES_A}
        for e in evs:
            for o in e['objs']:
                of.setdefault(o, e['ts'])
    a = pd.DataFrame([dict(user=k[0], win=k[1], **v) for k, v in out.items()])
    return a.rename(columns={c: 'A_' + c for c in fv.FEATURES_A})


A = ['A_' + c for c in fv.FEATURES_A]
UOP_LOG = ['uniq_obj_30m', 'uniq_vs_own_base', 'new_user_object_pair_count', 'max_popularity', 'obj_req_ratio',
           'n_kinds', 'object_id_sequential_ratio', 'pdp_deny_count', 'pdp_foreign_any']
UOP_OWN = ['cross_owner_object_count', 'new_user_owner_pair_count', 'n_distinct_owners', 'cross_owner_ok_count', 'cross_owner_bytes']
SETS = {'A': A, 'A+UOP_log': A + UOP_LOG, 'A+UOP_log+own': A + UOP_LOG + UOP_OWN, 'UOP_log only': UOP_LOG}


def main():
    wd = pd.read_csv(OUT / 'windows.csv.gz')
    http = http_events()
    a = a_features(http, wd)
    d = wd.merge(a, on=['user', 'win'], how='left')
    print('units', len(d), '| missing A', int(d[A[0]].isna().sum()))
    d[A] = d[A].fillna(0.0)
    tr_all = d[d.chunk.isin(TRAIN)]; tr = tr_all[tr_all.y == 0]
    te = d[~d.chunk.isin(TRAIN)].reset_index(drop=True); y = te.y.values
    print(f'train: {len(tr_all)} windows ({int(tr_all.y.sum())} attack) | test: {len(te)} ({int(y.sum())} attack)')
    print('\nA feature means (test) benign vs attack:')
    print(te.groupby('y')[A].mean().T.round(2).to_string())
    res = []

    def score(sn, mn, s, s_tr):
        neg = s[y == 0]; thr = np.quantile(s_tr, .99); thr_o = np.quantile(neg, .99)
        r = dict(features=sn, model=mn, ROC=roc_auc_score(y, s), PR_AUC=average_precision_score(y, s),
                 R_at_1pct=float((s[y == 1] > thr_o).mean()), R_deploy=float((s[y == 1] > thr).mean()),
                 FPR_deploy=float((neg > thr).mean()))
        for sc in ('n1_hard_benign', 'n3_benign_anomaly'):
            m = (te.scen.values == sc) & (y == 0)
            r['FPR_' + sc] = float((s[m] > thr).mean())
        res.append(r)

    rng = np.random.RandomState(0)
    for sn, cols in SETS.items():
        qt = QuantileTransformer(n_quantiles=200, output_distribution='uniform').fit(tr[cols])
        a_, b_ = qt.transform(tr[cols]), qt.transform(te[cols])
        sub = rng.choice(len(a_), min(len(a_), 20000), replace=False)
        for mn, m in {'IForest': IsolationForest(n_estimators=300, random_state=0).fit(a_),
                      'LOF': LocalOutlierFactor(n_neighbors=35, novelty=True).fit(a_[sub]),
                      'OCSVM': OneClassSVM(nu=0.01, gamma='scale').fit(a_[sub])}.items():
            score(sn, mn, -m.score_samples(b_), -m.score_samples(a_))
        xgb = XGBClassifier(n_estimators=300, max_depth=3, learning_rate=0.05, subsample=0.8, colsample_bytree=0.8,
                            scale_pos_weight=max(1.0, (tr_all.y == 0).sum() / max(1, tr_all.y.sum())),
                            random_state=0, n_jobs=2, eval_metric='aucpr').fit(tr_all[cols], tr_all.y)
        score(sn, 'XGBoost(sup)', xgb.predict_proba(te[cols])[:, 1], xgb.predict_proba(tr[cols])[:, 1])
        if sn == 'A+UOP_log':
            imp = pd.Series(xgb.feature_importances_, index=cols).sort_values(ascending=False)
            print('\nXGBoost A+UOP_log top importances:\n' + imp.head(8).round(3).to_string())
    r = pd.DataFrame(res)
    r.to_csv(OUT / 'results_a_vs_auop.csv', index=False)
    pd.set_option('display.width', 250)
    print('\n' + r.round(3).to_string(index=False))


if __name__ == '__main__':
    main()
