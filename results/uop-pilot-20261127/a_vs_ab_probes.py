#!/usr/bin/env python3
"""PILOT (dev): group A vs A+B on the NON-BOLA privilege probes (bfla, step_up, lateral_movement; sqli_waf = control).

Slice: campaign-v8-20261124T1132Z c0001..c0007 (DEV). Read-only.
Unit : (entity, 5-min window). entity = user (OPA token, else BFF audit username, by request id)
       or workload (OPA source SPIFFE principal for internal hops not originating at edge/waf/bff).
Label: window of the probe's entity overlapping [started-5, ended+30] of a probe -> that family; else benign.
A    : fv.FEATURES_A over the entity's requests (Envoy outermost hop; user/workload attribution is retrospective).
B    : ZT-only fields: n_dst, n_pair, pair_new_entity, pdp_deny_count/rate, xcloud_ratio (OPA) +
       bff_rbac_denied, bff_stepup_required, acr_high, device_untrusted (BFF PEP audit).
Eval : leave-one-chunk-out; detectors fit on benign windows of the other 6 chunks; rules: pdp_deny>0, 4xx>0.
"""
import base64, collections, gzip, json, sys, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import QuantileTransformer
from sklearn.metrics import roc_auc_score, average_precision_score
warnings.filterwarnings('ignore')
REPO = Path('/home/usr_23520414_gm_uit_edu_vn/KLTN/Zero-Trust-based-Security-Detection-and-Response')
sys.path.insert(0, str(REPO / 'ml'))
import features_v2 as fv

ROOT = REPO / 'results/campaign-v8-20261124T1132Z'
OUT = Path(__file__).parent
CHUNKS = [f'c000{i}-campaign-v7' for i in range(1, 8)]
W = 300
FRONT = ('edge-gateway', 'waf', 'bff')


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


def short(p):
    return p.split('/')[-1] if isinstance(p, str) else None


def collect():
    cache = OUT / 'probe_events.pkl.gz'
    if cache.exists():
        return pd.read_pickle(cache)
    rows = []
    for c in CHUNKS:
        d = ROOT / 'bg' / 'raw' / c
        req = {}   # rid -> dict(user, workload, opa: list of (src,dst,cloud_s,cloud_d,allow), bff events)
        def R(rid):
            return req.setdefault(rid, dict(user=None, wl=None, hops=[], bff=[], ts=None, method=None, path=None))
        for l in lines(d / 'opa.jsonl.gz'):
            a = (l.get('input') or {}).get('attributes') or {}
            h = ((a.get('request') or {}).get('http') or {}).get('headers') or {}
            rid = h.get('x-request-id')
            if not rid:
                continue
            r = R(rid)
            r['user'] = r['user'] or user_of(h)
            s, t = (a.get('source') or {}).get('principal'), (a.get('destination') or {}).get('principal')
            if s and short(s) not in FRONT and short(s) != 'opa-jwks-fetcher':
                r['wl'] = r['wl'] or s
            res = l.get('result')
            allow = res if isinstance(res, bool) else (res.get('allowed') if isinstance(res, dict) else None)
            r['hops'].append((s, t, allow))
            if r['ts'] is None and l.get('timestamp'):
                r['ts'] = pd.Timestamp(l['timestamp']).timestamp(); r['method'] = h.get(':method'); r['path'] = h.get(':path')
        for l in lines(d / 'bff.jsonl.gz'):
            rid = l.get('request_id')
            if rid:
                r = R(rid); r['user'] = r['user'] or l.get('username'); r['bff'].append(l)
                if r['ts'] is None:
                    r['ts'] = l.get('ts'); r['path'] = l.get('path'); r['method'] = l.get('method')
        env = {}
        for l in lines(d / 'envoy.jsonl.gz'):
            t = l.get('trace_id')
            if t in req:
                rt = float(l.get('response_time') or 0)
                if t not in env or rt > env[t][2]:
                    env[t] = (str(l.get('response_code')), float(l.get('bytes_sent') or 0), rt, l.get('method'), l.get('path'),
                              pd.Timestamp(l['timestamp']).timestamp())
        for rid, r in req.items():
            e = env.get(rid)
            ts = r['ts'] if r['ts'] is not None else (e[5] if e else None)
            if ts is None:
                continue
            for kind, ent in (('user', r['user']), ('workload', r['wl'])):
                if not ent:
                    continue
                rows.append(dict(chunk=c, rid=rid, kind=kind, entity=ent, ts=ts,
                                 method=(e[3] if e else None) or r['method'], path=(e[4] if e else None) or r['path'],
                                 code=e[0] if e else None, bytes=e[1] if e else None, rt=e[2] if e else None,
                                 hops=r['hops'] if kind == 'workload' else [h for h in r['hops'] if short(h[0]) in FRONT or True],
                                 bff=[(b.get('event'), b.get('acr'), b.get('device_trust')) for b in r['bff']]))
        print('chunk', c, 'requests', len(req), file=sys.stderr)
    df = pd.DataFrame(rows).sort_values('ts').reset_index(drop=True)
    df.to_pickle(cache)
    return df


A = ['A_' + c for c in fv.FEATURES_A]
B = ['b_n_dst', 'b_n_pair', 'b_pair_new_entity', 'b_pdp_deny_count', 'b_pdp_deny_rate', 'b_xcloud_ratio',
     'b_bff_rbac_denied', 'b_bff_stepup_required', 'b_acr_high', 'b_device_untrusted']


def cloud(p):
    return p.split('/')[3] if isinstance(p, str) and p.count('/') >= 4 else None


def windows(df):
    df['win'] = (df.ts // W).astype(int)
    obj_first = collections.defaultdict(dict); pair_first = collections.defaultdict(dict)
    out = []
    for (kind, ent, w), g in df.groupby(['kind', 'entity', 'win'], sort=False):
        pass
    for (kind, ent), ge in df.groupby(['kind', 'entity']):
        of, pf = obj_first[(kind, ent)], pair_first[(kind, ent)]
        for w, g in ge.groupby('win', sort=True):
            evs = [dict(req_id=r.rid, code=r.code if isinstance(r.code, str) else None, path=r.path, method=r.method, ts=r.ts,
                        bytes=r.bytes if r.bytes == r.bytes else None, rt=r.rt if r.rt == r.rt else None,
                        objs=fv.object_ids(r.path), stream='envoy', src=None, dst=None, decision=None, acr=None, posture=None)
                   for r in g.itertuples()]
            f = fv.window_features(evs, w * W, of, {})
            hops = [h for hs in g.hops for h in hs]
            if kind == 'user':
                hops = [h for h in hops if short(h[0]) in FRONT]
            else:
                hops = [h for h in hops if h[0] == ent]
            pairs = {(h[0], h[1]) for h in hops if h[0] and h[1]}
            dec = [h[2] for h in hops if isinstance(h[2], bool)]
            known = [(h[0], h[1]) for h in hops if cloud(h[0]) and cloud(h[1])]
            bff = [b for bs in g.bff for b in bs]
            row = dict(kind=kind, entity=ent, win=w, chunk=g.chunk.iloc[0], t0=g.ts.min(), t1=g.ts.max(),
                       **{'A_' + k: f[k] for k in fv.FEATURES_A},
                       b_n_dst=len({p[1] for p in pairs}), b_n_pair=len(pairs),
                       b_pair_new_entity=sum(1 for p in pairs if p not in pf),
                       b_pdp_deny_count=sum(x is False for x in dec), b_pdp_deny_rate=(sum(x is False for x in dec) / len(dec)) if dec else 0.0,
                       b_xcloud_ratio=(sum(cloud(a) != cloud(b) for a, b in known) / len(known)) if known else 0.0,
                       b_bff_rbac_denied=sum(e == 'rbac_denied' for e, _, _ in bff),
                       b_bff_stepup_required=sum(e is not None and 'step_up' in e for e, _, _ in bff),
                       b_acr_high=int(any(str(a) in ('high', '2', '3') for _, a, _ in bff)),
                       b_device_untrusted=int(any(t not in (None, True, 'trusted', 'true') for _, _, t in bff)))
            out.append(row)
            for e in evs:
                for o in e['objs']:
                    of.setdefault(o, e['ts'])
            for p in pairs:
                pf.setdefault(p, w)
    return pd.DataFrame(out)


def main():
    df = collect()
    print('attributed request rows', len(df), df.kind.value_counts().to_dict(), file=sys.stderr)
    wd = windows(df)
    probes = [json.loads(l) for l in open(ROOT / 'probes' / 'probes.jsonl')]
    t_lo = min(json.loads(l)['t_start'] for l in open(ROOT / 'bg' / 'chunks.jsonl'))
    t_hi = [json.loads(l) for l in open(ROOT / 'bg' / 'chunks.jsonl')][6]['t_end']
    probes = [p for p in probes if t_lo <= p['started'] <= t_hi]
    bola_users = {'victim%02d' % i for i in range(1, 13)}  # attack windows of BOLA actors are excluded below
    att = {json.loads(l)['request_id'] for l in open(ROOT / 'adapter' / 'requests.jsonl') if json.loads(l).get('verified_label') == 'attack'}
    bola_rids = set(df[df.rid.isin(att)].rid)
    bola_win = set(map(tuple, df[df.rid.isin(bola_rids)][['kind', 'entity', 'win']].values))
    wd['family'] = ''
    for p in probes:
        lo, hi = p['started'] - 5, p['ended'] + 30
        m = (wd.t1 >= lo) & (wd.t0 <= hi)
        if p['family'] == 'lateral_movement':
            m &= (wd.kind == 'workload') & wd.entity.str.endswith('/' + p['variant_env'].get('VP_SOURCE_PRINCIPAL', ''))
        else:
            m &= (wd.kind == 'user') & (wd.entity == 'testuser01')
        wd.loc[m, 'family'] = p['family']
    wd = wd[~wd[['kind', 'entity', 'win']].apply(tuple, axis=1).isin(bola_win)].reset_index(drop=True)
    print('probes in slice:', collections.Counter(p['family'] for p in probes))
    print('windows:', wd.groupby(['kind', 'family']).size().to_dict())
    print('testuser01 windows outside probes:', int(((wd.entity == 'testuser01') & (wd.family == '')).sum()))
    wd.to_csv(OUT / 'probe_windows.csv.gz', index=False)

    pos_fams = ['bfla', 'step_up', 'lateral_movement', 'sqli_waf']
    print('\nfeature means by family:')
    print(wd.groupby('family')[['A_n_req', 'A_pct_4xx', 'A_n_path', 'A_n_obj_new', 'b_n_pair', 'b_pair_new_entity',
                                'b_pdp_deny_count', 'b_bff_rbac_denied', 'b_bff_stepup_required']].mean().round(2).to_string())
    scores = {}
    for sn, cols in {'A': A, 'A+B': A + B, 'B only': B}.items():
        for mn in ('IForest', 'LOF', 'OCSVM'):
            s = np.full(len(wd), np.nan)
            for kind in ('user', 'workload'):
                for c in CHUNKS:
                    te = ((wd.chunk == c) & (wd.kind == kind)).values
                    tr = ((wd.chunk != c) & (wd.kind == kind) & (wd.family == '')).values
                    if not te.any() or tr.sum() < 50:
                        continue
                    qt = QuantileTransformer(n_quantiles=min(200, tr.sum()), output_distribution='uniform').fit(wd.loc[tr, cols])
                    a_, b_ = qt.transform(wd.loc[tr, cols]), qt.transform(wd.loc[te, cols])
                    sub = np.random.RandomState(0).choice(len(a_), min(len(a_), 15000), replace=False)
                    m = {'IForest': lambda: IsolationForest(n_estimators=200, random_state=0).fit(a_),
                         'LOF': lambda: LocalOutlierFactor(n_neighbors=35, novelty=True).fit(a_[sub]),
                         'OCSVM': lambda: OneClassSVM(nu=0.01, gamma='scale').fit(a_[sub])}[mn]()
                    s[te] = -m.score_samples(b_)
            scores[(sn, mn)] = s
    scores[('rule', '4xx>0')] = (wd.A_pct_4xx > 0).astype(float).values
    scores[('rule', 'pdp_deny>0')] = (wd.b_pdp_deny_count > 0).astype(float).values
    scores[('rule', 'bff_denied>0')] = ((wd.b_bff_rbac_denied + wd.b_bff_stepup_required) > 0).astype(float).values
    res = []
    for (sn, mn), s in scores.items():
        for fam in pos_fams:
            kind = 'workload' if fam == 'lateral_movement' else 'user'
            m = ((wd.kind == kind) & wd.family.isin(['', fam])).values & ~np.isnan(s)
            y = (wd.family[m] == fam).astype(int).values
            if y.sum() == 0:
                continue
            ss = s[m]; neg = ss[y == 0]; thr = np.quantile(neg, .99)
            res.append(dict(features=sn, model=mn, family=fam, pos=int(y.sum()), neg=int((y == 0).sum()),
                            ROC=roc_auc_score(y, ss), PR_AUC=average_precision_score(y, ss),
                            R_at_1pct=float((ss[y == 1] > thr).mean()), FPR_at_thr=float((neg > thr).mean())))
    r = pd.DataFrame(res)
    r.to_csv(OUT / 'results_a_vs_ab_probes.csv', index=False)
    pd.set_option('display.width', 250); pd.set_option('display.max_rows', 200)
    print('\n' + r.round(3).to_string(index=False))


if __name__ == '__main__':
    main()
