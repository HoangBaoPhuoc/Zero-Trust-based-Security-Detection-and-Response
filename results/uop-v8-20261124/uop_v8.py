#!/usr/bin/env python3
"""UOP (user-object-permission) request-level experiment on the OLD v8 campaign (read-only, offline).

Pre-registered before scoring (do not tune after looking at test):
  data      : valid background chunks of campaign-v8-20261120T0133Z (bg: c0001,c0002; bg2: c0004..c0008)
  unit      : one OBJECT request (kind vehicle|report) = first OPA decision row of that request_id carrying object_authz_v6
  label     : request_id in adapter/requests.jsonl with verified_label == attack  (260 verified unauthorized reads)
  train     : benign object requests of the first TRAIN_CHUNKS chunks (unsupervised; attack rows removed from fit)
  test      : all object requests of the remaining chunks
  features  : UOP set below. All history features are CAUSAL (only earlier requests of the same user, strict time order).
  detectors : IsolationForest, OneClassSVM, LocalOutlierFactor (novelty) on quantile-normalised features; fitted on benign train only
  baselines : PDP rule (verdict == foreign), each single feature
  threshold : (a) oracle 1% FPR on test benign, (b) deployable = 99th percentile of TRAIN benign scores
"""
import base64, collections, gzip, json, re, sys, bisect
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import QuantileTransformer
from sklearn.metrics import roc_auc_score, average_precision_score

ROOT = Path('/home/usr_23520414_gm_uit_edu_vn/KLTN/Zero-Trust-based-Security-Detection-and-Response/results/campaign-v8-20261120T0133Z')
OUT = Path(__file__).parent
CHUNKS = [('bg', 'c0001-campaign-v7'), ('bg', 'c0002-campaign-v7'), ('bg2', 'c0004-campaign-v7'), ('bg2', 'c0005-campaign-v7'),
          ('bg2', 'c0006-campaign-v7'), ('bg2', 'c0007-campaign-v7'), ('bg2', 'c0008-campaign-v7')]
TRAIN_CHUNKS = 4
UOP = ['uniq_obj_5m', 'uniq_obj_30m', 'bytes', 'newpair_30m', 'foreign_30m', 'other_users_prior']
VEH = re.compile(r'/vehicle/([0-9a-fA-F-]{36})/location')
REP = re.compile(r'report_id=(\d+)')


def user_of(h):
    t = h.get('x-access-token', '')
    try:
        p = t.split('.')[1]; p += '=' * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p)).get('preferred_username')
    except Exception:
        return None


def lines(path):
    for line in gzip.open(path, 'rt'):
        r = json.loads(line)
        yield json.loads(r['line']) if isinstance(r.get('line'), str) else r


def extract():
    rows = {}
    for sub, cid in CHUNKS:
        d = ROOT / sub / 'raw' / cid
        nrow = 0
        for l in lines(d / 'opa.jsonl.gz'):
            o = l.get('object_authz_v6')
            if not o or o.get('object_kind') in (None, 'none') or 'input' not in l:
                continue
            h = l['input']['attributes']['request']['http']['headers']
            rid = h.get('x-request-id')
            if not rid:
                continue
            if rid in rows:   # same request seen at another PEP: keep the strongest verdict (foreign > owner > unknown); fill missing user
                if rows[rid]['user'] is None:
                    rows[rid]['user'] = user_of(h)
                rank = {'unknown': 0, 'owner': 1, 'foreign': 2}
                if rank.get(o.get('object_verdict'), -1) > rank.get(rows[rid]['verdict'], -1):
                    rows[rid]['verdict'] = o.get('object_verdict')
                continue
            path = h.get(':path', '')
            m = VEH.search(path); m2 = REP.search(path)
            obj = m.group(1) if m else (m2.group(1) if m2 else None)
            if obj is None:
                continue
            rows[rid] = dict(rid=rid, chunk=cid, ts=l.get('timestamp'), user=user_of(h), kind=o['object_kind'], obj=obj,
                             verdict=o.get('object_verdict'), bytes=np.nan)
            nrow += 1
        want = {r['rid'] for r in rows.values() if r['chunk'] == cid}
        for l in lines(d / 'envoy.jsonl.gz'):
            t = l.get('trace_id')
            if t in want and l.get('bytes_sent') is not None:
                b = float(l['bytes_sent'])
                rows[t]['bytes'] = b if np.isnan(rows[t]['bytes']) else max(rows[t]['bytes'], b)
        print('chunk', cid, 'object requests', nrow, file=sys.stderr)
    df = pd.DataFrame(rows.values())
    df['ts'] = pd.to_datetime(df.ts, utc=True).astype('int64') / 1e9
    return df.sort_values('ts').reset_index(drop=True)


def features(df):
    last = collections.defaultdict(list)   # user -> list of (ts, obj, pair_new, foreign) causal
    seen_pair, obj_users = set(), collections.defaultdict(set)
    out = []
    for r in df.itertuples():
        h = last[r.user]
        pair_new = (r.user, r.obj) not in seen_pair
        others = len(obj_users[r.obj] - {r.user})
        h.append((r.ts, r.obj, pair_new, r.verdict == 'foreign'))
        w5 = [x for x in h if x[0] > r.ts - 300]; w30 = [x for x in h if x[0] > r.ts - 1800]
        out.append(dict(uniq_obj_5m=len({x[1] for x in w5}), uniq_obj_30m=len({x[1] for x in w30}),
                        newpair_30m=sum(x[2] for x in w30), foreign_30m=sum(x[3] for x in w30), other_users_prior=others))
        seen_pair.add((r.user, r.obj)); obj_users[r.obj].add(r.user)
        if len(h) > 400: del h[:200]
    return pd.concat([df, pd.DataFrame(out)], axis=1)


def rec_at(score, y, thr):
    return float((score[y == 1] > thr).mean()) if (y == 1).any() else float('nan')


def metrics(name, score, y, train_score, pattern, rows):
    neg = score[y == 0]
    thr_or = np.quantile(neg, 0.99)
    thr_dep = np.quantile(train_score, 0.99)
    res = dict(method=name, roc=roc_auc(y, score), pr=average_precision_score(y, score),
               rec_oracle1=rec_at(score, y, thr_or), rec_deploy=rec_at(score, y, thr_dep),
               fpr_deploy=float((neg > thr_dep).mean()))
    for p in ('burst', 'slow_drip'):
        m = (y == 0) | (pattern == p)
        res['roc_' + p] = roc_auc(y[m], score[m]) if (pattern == p).any() else float('nan')
        res['rec_oracle1_' + p] = rec_at(score[m], y[m], np.quantile(score[m][y[m] == 0], 0.99)) if (pattern == p).any() else float('nan')
    rows.append(res)


def roc_auc(y, s):
    return float(roc_auc_score(y, s)) if len(set(y)) > 1 else float('nan')


def main():
    cache = OUT / 'object_requests.csv.gz'
    if cache.exists():
        df = pd.read_csv(cache)
    else:
        df = features(extract()); df.to_csv(cache, index=False)
    att = {}
    for l in open(ROOT / 'adapter' / 'requests.jsonl'):
        r = json.loads(l)
        if r.get('verified_label') == 'attack':
            att[r['request_id']] = r.get('pattern')
    df['y'] = df.rid.isin(att).astype(int)
    df['pattern'] = df.rid.map(att).fillna('')
    df['bytes'] = df['bytes'].fillna(df['bytes'].median())
    chunks = [c for _, c in CHUNKS]
    tr_c, te_c = chunks[:TRAIN_CHUNKS], chunks[TRAIN_CHUNKS:]
    tr = df[df.chunk.isin(tr_c) & (df.y == 0)]
    te = df[df.chunk.isin(te_c)].reset_index(drop=True)
    print('object requests total', len(df), '| attack total found in valid chunks', int(df.y.sum()), 'of', len(att))
    print('train benign', len(tr), '| test', len(te), 'attack in test', int(te.y.sum()), collections.Counter(te[te.y == 1].pattern))
    print('verdict (test attack):', dict(collections.Counter(te[te.y == 1].verdict)), '| verdict (test benign):', dict(collections.Counter(te[te.y == 0].verdict)))
    y = te.y.values; pat = te.pattern.values
    rows = []
    # baselines
    rule = (te.verdict == 'foreign').astype(float).values
    metrics('RULE pdp_foreign', rule, y, (tr.verdict == 'foreign').astype(float).values, pat, rows)
    for f in UOP:
        metrics('single ' + f, te[f].values.astype(float), y, tr[f].values.astype(float), pat, rows)
    # anomaly detectors on benign-only fit
    qt = QuantileTransformer(n_quantiles=200, output_distribution='uniform').fit(tr[UOP])
    Xtr, Xte = qt.transform(tr[UOP]), qt.transform(te[UOP])
    sub = np.random.RandomState(0).choice(len(Xtr), min(len(Xtr), 20000), replace=False)
    dets = {'IForest': IsolationForest(n_estimators=300, random_state=0).fit(Xtr),
            'OCSVM': OneClassSVM(nu=0.01, gamma='scale').fit(Xtr[sub]),
            'LOF': LocalOutlierFactor(n_neighbors=35, novelty=True).fit(Xtr[sub])}
    for n, m in dets.items():
        metrics('UOP6 ' + n, -m.score_samples(Xte), y, -m.score_samples(Xtr), pat, rows)
    # ablation: drop PDP-derived feature (foreign_30m) and drop it + other_users to see what survives without the PDP verdict
    for tag, cols in (('no_pdp', [c for c in UOP if c != 'foreign_30m']), ('behaviour_only', ['uniq_obj_5m', 'uniq_obj_30m', 'bytes', 'newpair_30m'])):
        q = QuantileTransformer(n_quantiles=200, output_distribution='uniform').fit(tr[cols]); a, b = q.transform(tr[cols]), q.transform(te[cols])
        for n, m in {'IForest': IsolationForest(n_estimators=300, random_state=0).fit(a),
                     'LOF': LocalOutlierFactor(n_neighbors=35, novelty=True).fit(a[sub])}.items():
            metrics(f'{tag} {n}', -m.score_samples(b), y, -m.score_samples(a), pat, rows)
    res = pd.DataFrame(rows)
    res.to_csv(OUT / 'results.csv', index=False)
    pd.set_option('display.width', 250)
    print(res.round(3).to_string(index=False))


if __name__ == '__main__':
    main()
