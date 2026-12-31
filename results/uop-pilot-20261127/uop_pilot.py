#!/usr/bin/env python3
"""PILOT (dev) test of chị's UOP direction on a slice of the LIVE v8 campaign. Read-only, offline.

Declared before scoring:
  data     : campaign-v8-20261124T1132Z bg chunks c0001..c0007 (all 'valid'); ONLY burst BOLA exists in this slice.
             These chunks are hereby DEV data; the confirmation evaluation must use later chunks (slow/interleave start 28/11).
  unit     : (user, 5-min tumbling window) with >=1 object request (vehicle location | mechanic report)
  label    : window contains >=1 request with verified_label == attack (adapter/requests.jsonl)
  owner    : vehicle -> adapter/fixtures-offline.json (ground truth); report -> PDP verdict (owner/foreign), else unknown
  split    : fit detectors on BENIGN windows of c0001..c0004; score all windows of c0005..c0007
  sets     : SUP   = chị's 6 features
             SUP+AI= + AI-suggested user-object-permission features
             NO_OWNER = behaviour-only (no owner/PDP-derived feature): what is left if ownership is NOT known
  models   : IsolationForest, LOF(novelty), OneClassSVM on quantile-normalised features
  baselines: rule PDP verdict==foreign; rule cross_owner_object_count>0; single features
  threshold: deployable = 99th pct of TRAIN benign scores; also oracle 1% FPR on test benign
"""
import base64, bisect, collections, gzip, json, re, sys, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import QuantileTransformer
from sklearn.metrics import roc_auc_score, average_precision_score
warnings.filterwarnings('ignore')

ROOT = Path('/home/usr_23520414_gm_uit_edu_vn/KLTN/Zero-Trust-based-Security-Detection-and-Response/results/campaign-v8-20261124T1132Z')
OUT = Path(__file__).parent
CHUNKS = [f'c000{i}-campaign-v7' for i in range(1, 8)]
TRAIN = set(CHUNKS[:4])
W = 300
VEH = re.compile(r'/vehicle/([0-9a-fA-F-]{36})/location')
REP = re.compile(r'report_id=(\d+)')
RANK = {None: -1, 'unknown': 0, 'owner': 1, 'foreign': 2}


def user_of(h):
    try:
        p = h.get('x-access-token', '').split('.')[1]; p += '=' * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p)).get('preferred_username')
    except Exception:
        return None


def lines(path):
    for line in gzip.open(path, 'rt'):
        r = json.loads(line)
        yield json.loads(r['line']) if isinstance(r.get('line'), str) else r


def extract():
    rows, users = {}, {}
    for c in CHUNKS:
        d = ROOT / 'bg' / 'raw' / c
        for l in lines(d / 'opa.jsonl.gz'):
            h = ((((l.get('input') or {}).get('attributes') or {}).get('request') or {}).get('http') or {}).get('headers')
            if not h:
                continue
            rid = h.get('x-request-id')
            if not rid:
                continue
            u = user_of(h)
            if u:
                users[rid] = u
            o = l.get('object_authz_v6')
            if not o or o.get('object_kind') in (None, 'none'):
                continue
            r = rows.get(rid)
            if r is None:
                path = h.get(':path', '')
                m, m2 = VEH.search(path), REP.search(path)
                obj = m.group(1) if m else (m2.group(1) if m2 else None)
                if obj is None:
                    continue
                r = rows[rid] = dict(rid=rid, chunk=c, ts=l.get('timestamp'), user=None, kind=o['object_kind'], obj=obj,
                                     verdict=None, pdp_deny=False, bytes=np.nan, code=None)
            r['user'] = r['user'] or user_of(h)
            if RANK.get(o.get('object_verdict'), -1) > RANK.get(r['verdict'], -1):
                r['verdict'] = o.get('object_verdict')
            res = l.get('result')
            if res is False or (isinstance(res, dict) and res.get('allowed') is False):
                r['pdp_deny'] = True
        want = {k for k, v in rows.items() if v['chunk'] == c}
        for l in lines(d / 'envoy.jsonl.gz'):
            t = l.get('trace_id')
            if t in want:
                r = rows[t]
                if l.get('bytes_sent') is not None:
                    b = float(l['bytes_sent']); r['bytes'] = b if np.isnan(r['bytes']) else max(r['bytes'], b)
                if l.get('response_code') is not None:
                    r['code'] = int(l['response_code'])
        print('chunk', c, 'object requests so far', len(rows), file=sys.stderr)
    df = pd.DataFrame(rows.values())
    df['user'] = df.rid.map(users)
    df['ts'] = pd.to_datetime(df.ts, utc=True).astype('int64') / 1e9
    return df.sort_values('ts').reset_index(drop=True)


def annotate(df):
    owners = {v['vehicle_id']: u for u, v in json.load(open(ROOT / 'adapter' / 'fixtures-offline.json'))['owners'].items()}
    def owner(r):
        if r.kind == 'vehicle':
            return owners.get(r.obj)
        return r.user if r.verdict == 'owner' else ('__other__' if r.verdict == 'foreign' else None)
    df['owner'] = [owner(r) for r in df.itertuples()]
    df['cross'] = df.owner.notna() & (df.owner != df.user)
    seen_pair, seen_up, obj_users = set(), set(), collections.defaultdict(set)
    pn, upn, pop = [], [], []
    for r in df.itertuples():                                  # causal: only earlier requests
        pn.append((r.user, r.obj) not in seen_pair)
        upn.append(bool(r.cross) and (r.user, r.owner) not in seen_up)
        pop.append(len(obj_users[r.obj] - {r.user}))
        seen_pair.add((r.user, r.obj)); obj_users[r.obj].add(r.user)
        if r.cross: seen_up.add((r.user, r.owner))
    df['pair_new'], df['owner_pair_new'], df['popularity'] = pn, upn, pop
    df['ok'] = df.code.between(200, 299)
    df['err4'] = df.code.between(400, 499)
    df['num'] = pd.to_numeric(df.obj.where(df.kind == 'report'), errors='coerce')
    return df


def seq_ratio(nums):
    nums = [n for n in nums if n == n]
    if len(nums) < 2:
        return 0.0
    return sum(1 for a, b in zip(nums, nums[1:]) if a != b and abs(b - a) <= 2) / (len(nums) - 1)


def windows(df):
    df['win'] = (df.ts // W).astype(int)
    ts_by_u = {u: g.ts.values for u, g in df.groupby('user')}
    obj_by_u = {u: g.obj.values for u, g in df.groupby('user')}
    hist = collections.defaultdict(list)
    rows = []
    for (u, w), g in df.groupby(['user', 'win'], sort=True):
        we = (w + 1) * W; t = ts_by_u[u]
        lo30 = bisect.bisect_left(t, we - 1800); hi = bisect.bisect_left(t, we)
        objs = set(g.obj); cross = g[g.cross]
        base = np.median(hist[u]) if hist[u] else np.nan
        rows.append(dict(
            user=u, win=w, chunk=g.chunk.iloc[0], n_attack=int(g.y.sum()),
            scen=g.scen.mode().iloc[0] if g.scen.notna().any() else '',
            pdp_foreign_any=float((g.verdict == 'foreign').any()),
            # chị's list
            unique_object_count=len(objs), resp_bytes_sum=g.bytes.sum(), resp_bytes_mean=g.bytes.mean(),
            new_user_owner_pair_count=int(g.owner_pair_new.sum()), cross_owner_object_count=cross.obj.nunique(),
            object_id_sequential_ratio=seq_ratio(list(g.num)),
            # AI-suggested UOP extras
            n_obj_req=len(g), obj_req_ratio=len(objs) / len(g), new_user_object_pair_count=int(g.pair_new.sum()),
            n_distinct_owners=cross.owner.nunique(), cross_owner_ok_count=int(cross.ok.sum()),
            cross_owner_bytes=cross.bytes.sum(), err4_count=int(g.err4.sum()), pdp_deny_count=int(g.pdp_deny.sum()),
            n_kinds=g.kind.nunique(), max_popularity=int(g.popularity.max()),
            uniq_obj_30m=len(set(obj_by_u[u][lo30:hi])),
            uniq_vs_own_base=len(objs) / base if base == base and base > 0 else 1.0))
        hist[u].append(len(objs))
    return pd.DataFrame(rows)


SUP = ['unique_object_count', 'resp_bytes_sum', 'resp_bytes_mean', 'new_user_owner_pair_count', 'cross_owner_object_count',
       'object_id_sequential_ratio']
AI = ['n_obj_req', 'obj_req_ratio', 'new_user_object_pair_count', 'n_distinct_owners', 'cross_owner_ok_count', 'cross_owner_bytes',
      'err4_count', 'pdp_deny_count', 'n_kinds', 'max_popularity', 'uniq_obj_30m', 'uniq_vs_own_base']
OWNERISH = {'new_user_owner_pair_count', 'cross_owner_object_count', 'n_distinct_owners', 'cross_owner_ok_count',
            'cross_owner_bytes', 'pdp_deny_count'}
SETS = {'SUP': SUP, 'SUP+AI': SUP + AI, 'NO_OWNER': [c for c in SUP + AI if c not in OWNERISH]}


def evaluate(wd):
    tr = wd[wd.chunk.isin(TRAIN) & (wd.y == 0)]
    te = wd[~wd.chunk.isin(TRAIN)].reset_index(drop=True)
    y = te.y.values
    res = []

    def score(name, s, s_tr):
        neg = s[y == 0]; thr = np.quantile(s_tr, .99); thr_o = np.quantile(neg, .99)
        r = dict(method=name, ROC=roc_auc_score(y, s), PR_AUC=average_precision_score(y, s),
                 R_at_1pct_oracle=float((s[y == 1] > thr_o).mean()), R_deploy=float((s[y == 1] >= thr).mean() if thr > 0 else (s[y == 1] > thr).mean()),
                 FPR_deploy=float((neg >= thr).mean() if thr > 0 else (neg > thr).mean()))
        for sc in ('n1_hard_benign', 'n3_benign_anomaly'):
            m = (te.scen.values == sc) & (y == 0)
            r['FPR_' + sc] = float((s[m] >= thr).mean() if thr > 0 else (s[m] > thr).mean()) if m.any() else np.nan
        res.append(r)

    score('RULE pdp_foreign', te.pdp_foreign_any.values, tr.pdp_foreign_any.values)
    score('RULE cross_owner>0', (te.cross_owner_object_count > 0).astype(float).values,
          (tr.cross_owner_object_count > 0).astype(float).values)
    for f in SUP + ['uniq_obj_30m', 'new_user_object_pair_count']:
        score('single ' + f, te[f].astype(float).values, tr[f].astype(float).values)
    rng = np.random.RandomState(0)
    for sn, cols in SETS.items():
        qt = QuantileTransformer(n_quantiles=200, output_distribution='uniform').fit(tr[cols])
        a, b = qt.transform(tr[cols]), qt.transform(te[cols])
        sub = rng.choice(len(a), min(len(a), 20000), replace=False)
        for mn, m in {'IForest': IsolationForest(n_estimators=300, random_state=0).fit(a),
                      'LOF': LocalOutlierFactor(n_neighbors=35, novelty=True).fit(a[sub]),
                      'OCSVM': OneClassSVM(nu=0.01, gamma='scale').fit(a[sub])}.items():
            score(f'{sn} {mn}', -m.score_samples(b), -m.score_samples(a))
    return tr, te, pd.DataFrame(res)


def main():
    cache = OUT / 'object_requests.csv.gz'
    df = pd.read_csv(cache) if cache.exists() else extract()
    if not cache.exists():
        df.to_csv(cache, index=False)
    att = {json.loads(l)['request_id'] for l in open(ROOT / 'adapter' / 'requests.jsonl')
           if json.loads(l).get('verified_label') == 'attack'}
    scen = {}
    for l in open(ROOT / 'bg' / 'background.jsonl'):
        r = json.loads(l); scen[r['request_id']] = r.get('scenario')
    df['y'] = df.rid.isin(att).astype(int); df['scen'] = df.rid.map(scen)
    df = annotate(df)
    print('object requests', len(df), '| users None', int(df.user.isna().sum()), '| attack req', int(df.y.sum()), 'of', len(att))
    print('verdict | attack:', df[df.y == 1].verdict.value_counts(dropna=False).to_dict(),
          '| benign:', df[df.y == 0].verdict.value_counts(dropna=False).to_dict())
    print('cross (fixture owner) | attack:', int(df[df.y == 1].cross.sum()), '| benign:', int(df[df.y == 0].cross.sum()))
    print('bytes | attack:', df[df.y == 1].bytes.describe()[['mean', 'min', 'max']].round(0).to_dict(),
          '| benign:', df[df.y == 0].bytes.describe()[['mean', 'min', 'max']].round(0).to_dict())
    print('numeric report ids:', int(df.num.notna().sum()), '| kinds:', df.kind.value_counts().to_dict())
    df = df[df.user.notna()]
    wd = windows(df); wd['y'] = (wd.n_attack > 0).astype(int)
    wd.to_csv(OUT / 'windows.csv.gz', index=False)
    tr, te, res = evaluate(wd)
    print(f'windows: train benign {len(tr)} | test {len(te)} (attack {int(te.y.sum())}); '
          f'test benign scen: {te[te.y == 0].scen.value_counts().to_dict()}')
    print('\nfeature means (test) attack vs benign:')
    print(te.groupby('y')[SUP + AI].mean().T.round(2).to_string())
    res.to_csv(OUT / 'results.csv', index=False)
    pd.set_option('display.width', 250)
    print('\n' + res.round(3).to_string(index=False))


if __name__ == '__main__':
    main()
