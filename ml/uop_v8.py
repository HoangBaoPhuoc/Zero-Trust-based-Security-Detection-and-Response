#!/usr/bin/env python3
"""BOLA detection on campaign v8 env2, by state of the Zero Trust authorization evidence.

Research question: how well do the identity + authorization logs of the Zero Trust layer detect BOLA when the
authorization evidence (BFF-learned owner/foreign verdict in the OPA decision log) is complete, decayed or missing, and
where is machine learning needed? Real decay exists in the data: the BFF learns report ownership only at creation and
keeps it 24 h, so a user's older own reports come back `unknown`. Two rules bracket what a rule can do without ML:
`pdp_foreign` (ignore missing evidence) and `pdp_foreign_or_unknown` (treat missing evidence as suspicious).
Group A + UOP (identity-attributed user-object behaviour, no PDP verdict) is the ML answer; B_AUTHZ = PDP features.

Analysis plan (declared 03/12/2026, before any env2 window from c0015 on was scored):

  data    : results/campaign-v8-env2-20261129T1521Z only. env1 is NOT mixed in (its PDP vehicle verdict was always `unknown`
            and half of its attack units have no logs).
            sources = valid chunk exports (bg/raw, bg2/raw) + gap exports made by tests/export_gaps_v8.py (gaps/), deduplicated
            by request id. c0013/c0014 are warm-up: they only feed the causal history (new pairs, popularity, baselines).
  unit    : (user, 5-min window sliding every 1 min, as in the proposal) with >= 1 object request (vehicle location |
            mechanic report). An attack episode is never split across windows; benign windows of a user overlap, so the
            bootstrap resamples benign (user, hour) blocks, not single windows. False alerts are also counted as episodes
            (consecutive flagged windows of a user) per day.
  labels  : attack window   = holds >= 1 request with verified_label == attack (attacks-supp/adapter/requests.jsonl)
            context window  = holds only the attacker's setup / interleaved own requests of a unit -> excluded everywhere
            benign class    = HB:<H1..H4> (hardbenign/requests.jsonl) > bg:<scenario> (background.jsonl)
  split   : history  t <  T_EVAL (start of c0015)
            train    T_EVAL <= t < T_VAL   benign windows + train:burst attack windows
            val      T_VAL  <= t < T_TEST  benign windows + train:burst attack windows   (model / hyper-parameter selection)
            test     t >= T_TEST (end of c0022) benign windows + ALL holdout:slow and holdout:interleave attack windows (wherever they are)
            The `dev` command never builds test or holdout rows. The `final` command runs once (marker file) with the
            hyper-parameters frozen in selection.json, refits on train+val, and scores test.
  features: docs/CHOT-HUONG-NGHIEN-CUU-UOP-2026-11-27.md section 10. Two modes: with and without the PDP-verdict features
            (pdp_foreign_any, pdp_deny_count), because the verdict is close to the label. Owner features = upper bound only.
  models  : IsolationForest, LOF(novelty), OneClassSVM fit on benign train windows (QuantileTransformer fit on the same rows);
            XGBoost supervised (proposal's model) as reference. Small grids, chosen per (feature set, model) by val PR-AUC.
  primary : the model with the best val PR-AUC on A+UOP_noPDP (ties: higher recall, then lower FPR), compared with the same
            model on A; also the best unsupervised one (IForest/LOF/OCSVM), since the advisor's direction is anomaly detection.
            dev is rerun after the gap export (more burst units); only `final` is restricted to one run.
  threshold: deployable = 99th percentile of the training benign scores, plus a strict one at the 99.9th (no tuning on test);
            oracle recall at 1% / 0.1% test FPR is reported next to them.
  headline: unit recall (share of attack units with >= 1 flagged window) and false alerts per day (consecutive flagged
            benign windows of a user = one alert), at both thresholds. Window-level PR-AUC is secondary: one attack spans
            ~5 overlapping windows.
  metrics : ROC-AUC, PR-AUC, window recall, unit recall, detection latency, FPR per benign class (H1..H4, bg scenarios),
            per attack variant; 95% bootstrap CI (attack units and benign windows resampled separately, 1000 reps).
            Paired-bootstrap ΔPR-AUC for A+UOP_noPDP - A, A+UOP - A, A+UOP - rule (proposal Mục 7 / phụ lục Mục 2.5),
            and a PASS/FAIL table of the Mục 7 criteria (recall >= 0.80 at 1% FPR, >= 0.70 on unseen variants, CI excludes 0).
  thinning: phụ lục 17/11 Bước 4 'evidence thinned (simulated)': the PDP `foreign` verdict is hidden for a random fraction
            p in {0, .25, .5, .75, .9, 1} of the attacked/foreign OBJECTS (all reads of a masked object lose it, as when the
            BFF never learned that grant), 5 random masks per level, train and test alike; rule vs A+UOP vs A+UOP_noPDP vs A.

Amendment 04/12/2026 (declared before `final` ran; the test partition had not been scored by anything):
  alerts  : false alerts per day now apply a per-user cooldown of COOLDOWN (15 min) after an alert fires, as a SIEM does;
            the former count (consecutive flagged windows = one alert) is kept as false_alert_episodes_per_day.
  split   : fix: holdout (slow/interleave) attack windows that ran before T_EVAL were put in `history`; they are test.
  recovery: log-derived ownership memory. A request whose PDP verdict is `unknown` is re-labelled from EARLIER log lines
            only (causal): if some user U earlier got verdict `owner` on that object, the read is `owner` when its user is
            U and `foreign` otherwise. Window columns *_rec and evidence_rec; rules pdp_foreign_rec, pdp_foreign_or_unknown_rec;
            feature set A+UOP_rec (B_AUTHZ from recovered verdicts). Objects whose owner never appears in the logs stay
            `missing`.
  cascade : rule + ML. foreign -> alert; complete owner evidence -> no alert; windows with unknown evidence -> the
            A+UOP_noPDP model (primary supervised and primary unsupervised), thresholds = 99th / 99.9th pct of the model's
            score on training benign windows that are routed to it. CASCADE uses raw verdicts, CASCADE_rec recovered ones.
  thinning: a masked object now loses ALL its verdicts (owner reads too, as when the BFF never learned the grant), and
            recovery cannot use it either; the cascades are thinned alongside the rules.

Amendment 2, 04/12/2026 (declared before `final` ran; the test partition had not been scored by anything):
  models  : the primary unsupervised model is LOF (fixed, constant PRIMARY_UNSUP), replacing "best val PR-AUC among
            IForest/LOF/OCSVM" (which picked OCSVM). Criterion, applied on val only (ml/compare_models_v8.py,
            results/uop-v8-analysis/compare/): unit recall of CASCADE_rec at 50% evidence thinning, then false alerts/day.
            Val (10 burst units): LOF 1.00 / 25, XGBoost 1.00 / 36, OCSVM 0.86 / 9, IForest 0.60 / 5 alerts per day.
            XGBoost stays the supervised model (proposal), reported as the reference with labels.
            All four models (CASCADE_MODELS) now run in the cascades and the thinning curves of `dev` and `final`;
            ΔPR-AUC and the Mục 7 table are reported for LOF and XGBoost.

usage:
  python ml/uop_v8.py audit      # counts per partition/class, attack-unit log coverage (no scores)
  python ml/uop_v8.py dev        # train/val only -> results/uop-v8-analysis/dev/, selection.json
  python ml/uop_v8.py final      # once, after collection + gap export are finished
"""
import argparse, base64, bisect, collections, gzip, hashlib, json, re, sys, time, warnings
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import QuantileTransformer
from sklearn.metrics import roc_auc_score, average_precision_score
warnings.filterwarnings('ignore')

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / 'ml'))
import features_v2 as fv  # noqa: E402

CAMPAIGN = REPO / 'results/campaign-v8-env2-20261129T1521Z'
OUT = REPO / 'results/uop-v8-analysis'
W = 300          # window length (s): 5 min, as in the proposal
STEP = 60        # slide (s): 1 min, as in the proposal
WARMUP = ('c0013', 'c0014')
VAL_FROM, LAST_DEV, EVAL_FROM = 'c0020', 'c0022', 'c0015'   # chunk whose start opens the partition
VEH = re.compile(r'/vehicle/([0-9a-fA-F-]{36})/location')
REP = re.compile(r'report_id=(\d+)')
RANK = {None: -1, 'unknown': 0, 'owner': 1, 'foreign': 2}

A = ['A_' + c for c in fv.FEATURES_A]
UOP = ['unique_object_count', 'resp_bytes_sum', 'new_user_object_pair_count', 'uniq_obj_30m', 'uniq_vs_own_base',
       'max_popularity', 'obj_req_ratio', 'pdp_foreign_any', 'pdp_deny_count', 'pdp_unknown_count']
PDP = ['pdp_foreign_any', 'pdp_deny_count', 'pdp_unknown_count']      # B_AUTHZ: only exists thanks to the Zero Trust layer
PDP_REC = ['pdp_foreign_any_rec', 'pdp_deny_count', 'pdp_unknown_count_rec']   # B_AUTHZ after log-derived ownership recovery
RULES = {'pdp_foreign': lambda d: (d.pdp_foreign_any > 0).astype(float).values,                  # ignore missing evidence
         'pdp_foreign_or_unknown': lambda d: ((d.pdp_foreign_any > 0) | (d.pdp_unknown_count > 0)).astype(float).values,
         'pdp_foreign_rec': lambda d: (d.pdp_foreign_any_rec > 0).astype(float).values,
         'pdp_foreign_or_unknown_rec': lambda d: ((d.pdp_foreign_any_rec > 0) | (d.pdp_unknown_count_rec > 0)).astype(float).values}
COOLDOWN = 900   # s: after a false alert on a user, further flagged windows of that user within 15 min raise no new alert
BIG = 1e6        # cascade score of a window decided by the rule part
EVIDENCE = ('complete', 'partial', 'missing')
OWN = ['cross_owner_object_count', 'new_user_owner_pair_count', 'n_distinct_owners', 'cross_owner_ok_count', 'cross_owner_bytes']
_AUOP = A + [c for c in UOP if c not in ('unique_object_count', 'new_user_object_pair_count')]   # A already has n_obj, n_obj_new
SETS = {
    'A': A,
    'UOP': UOP,
    'UOP_noPDP': [c for c in UOP if c not in PDP],
    'A+UOP': _AUOP,
    'A+UOP_noPDP': [c for c in _AUOP if c not in PDP],
    'A+UOP_rec': [c for c in _AUOP if c not in PDP] + PDP_REC,
    'A+UOP+owner(upper)': _AUOP + OWN,
}
CASCADE_SET = 'A+UOP_noPDP'
PRIMARY_UNSUP = 'LOF'                                   # amendment 2, 04/12
CASCADE_MODELS = ('LOF', 'XGBoost', 'OCSVM', 'IForest')   # all run in cascades + thinning
PRIMARY_SET, BASE_SET = 'A+UOP_noPDP', 'A'
GRID = {
    'IForest': [dict(max_features=f, max_samples=s) for f in (1.0, 0.5) for s in (256, 1024)],
    'LOF': [dict(n_neighbors=k) for k in (20, 35, 60)],
    'OCSVM': [dict(nu=n, gamma=g) for n in (0.01, 0.05) for g in ('scale', 0.1)],
    'XGBoost': [dict(max_depth=d, learning_rate=l) for d in (3, 5) for l in (0.05, 0.1)],
}
FIT_CAP = 20000


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- sources ------------------------------------------------
def chunk_ledger():
    rows = []
    for part in ('bg', 'bg2'):
        f = CAMPAIGN / part / 'chunks.jsonl'
        if f.exists():
            for l in open(f):
                j = json.loads(l)
                rows.append(dict(cid=j['chunk_id'], short=j['chunk_id'][:5], part=part, t_start=j['t_start'], t_end=j['t_end'],
                                 status=j['status']))
    return sorted(rows, key=lambda r: r['t_start'])


def boundaries():
    """Fixed by declaration: test starts where c0022 ends (so the c0022->c0023 export gap is test, not val)."""
    led = {r['short']: r for r in chunk_ledger()}
    return dict(T_EVAL=led[EVAL_FROM]['t_start'] - 180, T_VAL=led[VAL_FROM]['t_start'] - 180, T_TEST=led[LAST_DEV]['t_end'])


def sources(until=None):
    """(name, raw dir) of every usable export; `until` drops sources that start at/after that time (dev must not read test)."""
    out = []
    for r in chunk_ledger():
        d = CAMPAIGN / r['part'] / 'raw' / r['cid']
        if r['status'] == 'valid' and (d / 'opa.jsonl.gz').exists() and (until is None or r['t_start'] - 180 < until):
            out.append((r['cid'][:5], d, r['t_start'] - 180, r['t_end']))
    for d in sorted((CAMPAIGN / 'gaps').glob('*/')):
        meta = d / 'gap.json'
        if meta.exists() and (d / 'opa.jsonl.gz').exists():
            m = json.loads(meta.read_text())
            if until is None or m['start'] < until:
                out.append(('gap-' + d.name, d, m['start'], m['end']))
    return sorted(out, key=lambda s: s[2])


# ---------------------------------------------------------------- extraction ---------------------------------------------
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


def extract_source(name, d):
    """-> (object requests, http requests) of one raw export. Cached per source."""
    cache = OUT / 'cache'
    fo, fh = cache / f'{name}.obj.csv.gz', cache / f'{name}.http.csv.gz'
    if fo.exists() and fh.exists():
        return pd.read_csv(fo, dtype={'obj': str}), pd.read_csv(fh, dtype={'code': str})
    rows, users = {}, {}
    for l in lines(d / 'opa.jsonl.gz'):
        h = ((((l.get('input') or {}).get('attributes') or {}).get('request') or {}).get('http') or {}).get('headers')
        if not h or not h.get('x-request-id'):
            continue
        rid = h['x-request-id']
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
            r = rows[rid] = dict(rid=rid, src=name, ts=l.get('timestamp'), kind=o['object_kind'], obj=obj, verdict=None,
                                 pdp_deny=False, bytes=np.nan, code=np.nan)
        if RANK.get(o.get('object_verdict'), -1) > RANK.get(r['verdict'], -1):
            r['verdict'] = o.get('object_verdict')
        res = l.get('result')
        if res is False or (isinstance(res, dict) and res.get('allowed') is False):
            r['pdp_deny'] = True
    http = {}
    for l in lines(d / 'envoy.jsonl.gz'):
        t = l.get('trace_id')
        if not t:
            continue
        if t in rows:
            r = rows[t]
            if l.get('bytes_sent') is not None:
                b = float(l['bytes_sent']); r['bytes'] = b if np.isnan(r['bytes']) else max(r['bytes'], b)
            if l.get('response_code') is not None:
                r['code'] = int(l['response_code'])
        if t in users:                                  # ~5 hops per request: keep the outermost (largest response_time)
            rt = float(l.get('response_time') or 0)
            if t not in http or rt > http[t]['rt']:
                http[t] = dict(req_id=t, user=users[t], ts=pd.Timestamp(l['timestamp']).timestamp(), method=l.get('method'),
                               path=l.get('path'), code=str(l.get('response_code')), bytes=float(l.get('bytes_sent') or 0),
                               rt=rt, src=name)
    obj = pd.DataFrame(rows.values(), columns=['rid', 'src', 'ts', 'kind', 'obj', 'verdict', 'pdp_deny', 'bytes', 'code'])
    obj['user'] = obj.rid.map(users)
    obj['ts'] = pd.to_datetime(obj.ts, utc=True, format='ISO8601').astype('int64') / 1e9
    hdf = pd.DataFrame(http.values(), columns=['req_id', 'user', 'ts', 'method', 'path', 'code', 'bytes', 'rt', 'src'])
    cache.mkdir(parents=True, exist_ok=True)
    obj.to_csv(fo, index=False); hdf.to_csv(fh, index=False)
    log(f'{name}: {len(obj)} object requests, {len(hdf)} http requests with user')
    return obj, hdf


def load_all(until=None):
    objs, https = [], []
    for name, d, _, _ in sources(until):
        o, h = extract_source(name, d)
        objs.append(o); https.append(h)
    obj = pd.concat(objs).drop_duplicates('rid').sort_values('ts').reset_index(drop=True)
    http = pd.concat(https).drop_duplicates('req_id').sort_values('ts').reset_index(drop=True)
    return obj, http


# ---------------------------------------------------------------- labels -------------------------------------------------
def unit_table():
    units = json.load(open(CAMPAIGN / 'attacks-supp/plan.json'))['units']
    return pd.DataFrame([dict(unit=u['unit_id'], actor=u['actor'], victim=u['victim'], workflow=u['workflow'],
                              group=u['variant_group'], u_start=u['start'], u_end=u['end']) for u in units])


def request_labels():
    """rid -> (lab, unit) for attack-unit requests; rid -> scenario; rid -> hard-benign behaviour."""
    ut = unit_table()
    lab = {}
    for r in map(json.loads, open(CAMPAIGN / 'attacks-supp/adapter/requests.jsonl')):
        m = ut[(ut.actor == r['entity']) & (ut.u_start - 5 <= r['start']) & (r['start'] <= ut.u_end + 5)]
        unit = m.unit.iloc[0] if len(m) else None
        lab[r['request_id']] = ('attack' if r.get('verified_label') == 'attack' else 'context', unit)
    scen, hb = {}, {}
    for part in ('bg', 'bg2'):
        f = CAMPAIGN / part / 'background.jsonl'
        if f.exists():
            for r in map(json.loads, open(f)):
                if 'request_id' in r:
                    scen[r['request_id']] = r.get('scenario')
    for r in map(json.loads, open(CAMPAIGN / 'hardbenign/requests.jsonl')):
        s = r.get('scenario') or ''
        if s.startswith('H'):
            hb[r['request_id']] = s.split('_')[0]
    return lab, scen, hb, ut


def annotate(df):
    """Owner (vehicle: fixture ground truth; report: PDP verdict) and causal per-request history."""
    owners = {v['vehicle_id']: u for u, v in
              json.load(open(CAMPAIGN / 'attacks-supp/adapter/fixtures-offline.json'))['owners'].items()}

    def owner(r):
        if r.kind == 'vehicle':
            return owners.get(r.obj)
        return r.user if r.verdict == 'owner' else ('__other__' if r.verdict == 'foreign' else None)
    df['owner'] = [owner(r) for r in df.itertuples()]
    df['cross'] = df.owner.notna() & (df.owner != df.user)
    seen_pair, seen_up, obj_users = set(), set(), collections.defaultdict(set)
    pn, upn, pop = [], [], []
    for r in df.itertuples():                                   # causal: only earlier requests
        pn.append((r.user, r.obj) not in seen_pair)
        upn.append(bool(r.cross) and (r.user, r.owner) not in seen_up)
        pop.append(len(obj_users[r.obj] - {r.user}))
        seen_pair.add((r.user, r.obj)); obj_users[r.obj].add(r.user)
        if r.cross:
            seen_up.add((r.user, r.owner))
    df['pair_new'], df['owner_pair_new'], df['popularity'] = pn, upn, pop
    df['ok'] = df.code.between(200, 299)
    df['verdict_rec'] = recover_verdicts(df)
    return df


def recover_verdicts(df):
    """Log-derived ownership memory (causal). An `unknown`/missing verdict becomes owner/foreign when an EARLIER log line
    gave some user the verdict `owner` on the same object. Input must be sorted by ts."""
    owner_mem, out = {}, []
    for r in df.itertuples():
        key = (r.kind, r.obj)
        v = r.verdict if r.verdict in ('owner', 'foreign') else None
        if v is None:
            o = owner_mem.get(key)
            v = None if o is None else ('owner' if o == r.user else 'foreign')
        out.append(v if v is not None else 'unknown')
        if r.verdict == 'owner':
            owner_mem[key] = r.user
    return out


def _mode(vals):
    vals = [v for v in vals if isinstance(v, str) and v]
    return collections.Counter(vals).most_common(1)[0][0] if vals else None


def window_ends(ts):
    """Ends (multiples of STEP) of every sliding window [end - W, end) that contains at least one of the timestamps."""
    first = (np.floor(np.asarray(ts) / STEP).astype(np.int64) + 1) * STEP
    return np.unique(first[:, None] + STEP * np.arange(W // STEP)[None, :])


def uop_windows(df):
    """Sliding windows [end - 5 min, end), end every minute, per user; only windows with >= 1 object request."""
    rows = []
    for u, g in df.groupby('user', sort=True):
        g = g.sort_values('ts')
        ts = g.ts.values; obj = g.obj.values; byts = g.bytes.values.astype(float); verdict = g.verdict.values
        pair_new = g.pair_new.values; own_new = g.owner_pair_new.values; pop = g.popularity.values
        cross = g.cross.values; ok = g.ok.values; owner = g.owner.values; deny = g.pdp_deny.values
        vrec = g.verdict_rec.values
        lab = g.lab.values; unit = g.unit.values; hb = g.hb.values; scen = g.scen.values; src = g.src.values
        past_end, past_cnt = [], []                        # earlier windows of this user, for the personal baseline
        for end in window_ends(ts):
            a = end - W
            lo, hi = bisect.bisect_left(ts, a), bisect.bisect_left(ts, end)
            if hi <= lo:
                continue
            s = slice(lo, hi)
            objs = set(obj[s]); n = hi - lo
            k = bisect.bisect_right(past_end, a)            # windows that ended before this one starts (no overlap)
            base = float(np.median(past_cnt[:k])) if k else np.nan
            lo30 = bisect.bisect_left(ts, end - 1800)
            is_att = lab[s] == 'attack'; is_ctx = lab[s] == 'context'
            cm = cross[s].astype(bool)
            rows.append(dict(
                user=u, win=int(end // STEP), t0=float(a), src=src[lo], n_obj_req=n,
                n_attack=int(is_att.sum()), n_context=int(is_ctx.sum()),
                unit=_mode(unit[s][is_att]) or _mode(unit[s][is_ctx]),
                first_attack_ts=float(ts[s][is_att].min()) if is_att.any() else np.nan,
                hb=_mode(hb[s]), scen=_mode(scen[s]),
                unique_object_count=len(objs), resp_bytes_sum=float(np.nansum(byts[s])),
                new_user_object_pair_count=int(pair_new[s].sum()), uniq_obj_30m=len(set(obj[lo30:hi])),
                uniq_vs_own_base=len(objs) / base if base == base and base > 0 else 1.0,
                max_popularity=int(pop[s].max()), obj_req_ratio=len(objs) / n,
                pdp_foreign_any=float((verdict[s] == 'foreign').any()), pdp_deny_count=int(deny[s].sum()),
                foreign_objs='|'.join(sorted(set(obj[s][verdict[s] == 'foreign']))),
                foreign_reqs='|'.join(obj[s][verdict[s] == 'foreign']),
                pdp_unknown_count=int(((verdict[s] == 'unknown') | pd.isna(verdict[s])).sum()),
                owner_reqs='|'.join(obj[s][verdict[s] == 'owner']),
                pdp_foreign_any_rec=float((vrec[s] == 'foreign').any()),
                pdp_unknown_count_rec=int((vrec[s] == 'unknown').sum()),
                foreign_objs_rec='|'.join(sorted(set(obj[s][vrec[s] == 'foreign']))),
                foreign_reqs_rec='|'.join(obj[s][vrec[s] == 'foreign']),
                owner_reqs_rec='|'.join(obj[s][vrec[s] == 'owner']),
                cross_owner_object_count=len(set(obj[s][cm])), new_user_owner_pair_count=int(own_new[s].sum()),
                n_distinct_owners=len(set(owner[s][cm])), cross_owner_ok_count=int(ok[s][cm].sum()),
                cross_owner_bytes=float(np.nansum(byts[s][cm]))))
            past_end.append(end); past_cnt.append(len(objs))
    return with_evidence(pd.DataFrame(rows))


def with_evidence(d):
    """Evidence state of a window: complete = every object request has an owner/foreign verdict; missing = none has;
    partial = in between."""
    d = d.copy()
    d['evidence'] = np.select([d.pdp_unknown_count == 0, d.pdp_unknown_count >= d.n_obj_req], ['complete', 'missing'], 'partial')
    d['evidence_rec'] = np.select([d.pdp_unknown_count_rec == 0, d.pdp_unknown_count_rec >= d.n_obj_req],
                                  ['complete', 'missing'], 'partial')
    return d


def a_features(http, units):
    """Group A (proposal, features_v2.FEATURES_A) over ALL HTTP requests of the user in each sliding window.
    n_obj_new: objects whose first touch by this user is not before the window start (causal)."""
    want = units.groupby('user').win.apply(list).to_dict()
    out = []
    for u, g in http.groupby('user', sort=True):
        if u not in want:
            continue
        g = g.sort_values('ts')
        ts = g.ts.values
        evs = [dict(req_id=r.req_id, code=r.code, path=r.path, method=r.method, ts=r.ts, bytes=r.bytes, rt=r.rt,
                    objs=fv.object_ids(r.path), stream='envoy', src=None, dst=None, decision=None, acr=None, posture=None)
               for r in g.itertuples()]
        first = {}
        for e in evs:
            for o in e['objs']:
                first.setdefault(o, e['ts'])
        for w in want[u]:
            end = w * STEP; a = end - W
            lo, hi = bisect.bisect_left(ts, a), bisect.bisect_left(ts, end)
            f = fv.window_features(evs[lo:hi], a, first, {}) if hi > lo else {k: 0.0 for k in fv.FEATURES_A}
            out.append(dict(user=u, win=w, **{'A_' + k: f[k] for k in fv.FEATURES_A}))
    return pd.DataFrame(out)


def build(final):
    b = boundaries()
    obj, http = load_all(None if final else b['T_TEST'])
    lab, scen, hb, ut = request_labels()
    obj['lab'] = obj.rid.map(lambda r: lab.get(r, (None, None))[0])
    obj['unit'] = obj.rid.map(lambda r: lab.get(r, (None, None))[1])
    obj['scen'], obj['hb'] = obj.rid.map(scen), obj.rid.map(hb)
    # A few attack reads reach the logs under a different request id than the adapter ledger holds (seen once: the third
    # read of E2U021 carried an Envoy-generated id). A read by a unit's actor, inside the unit's span, that the PDP marks
    # `foreign` is a call made by that attack run (proposal: positive = holds >= 1 call of an attack run) -> attack.
    fb = 0
    for r in ut.itertuples():
        m = obj.lab.isna() & (obj.user == r.actor) & obj.ts.between(r.u_start - 5, r.u_end + 5) & (obj.verdict == 'foreign')
        if m.any():
            obj.loc[m, 'lab'], obj.loc[m, 'unit'] = 'attack', r.unit
            fb += int(m.sum())
    n_nouser = int(obj.user.isna().sum())
    obj = annotate(obj[obj.user.notna()].reset_index(drop=True))
    wd = uop_windows(obj)
    wd = wd.merge(a_features(http, wd), on=['user', 'win'], how='left')
    wd[A] = wd[A].fillna(0.0)
    wd = wd.merge(ut[['unit', 'group', 'workflow', 'u_start']], on='unit', how='left')
    wd['y'] = (wd.n_attack > 0).astype(int)
    wd['cls'] = np.where(wd.y == 1, 'attack:' + wd.group.fillna('?').str.split(':').str[-1],
                np.where(wd.n_context > 0, 'context', np.where(wd.hb.notna(), 'HB:' + wd.hb.fillna(''),
                         'bg:' + wd.scen.fillna('unknown'))))
    holdout = wd.group.fillna('').str.startswith('holdout')
    # holdout attack windows are test wherever they fall (some interleave units ran before T_EVAL; fixed 04/12)
    part = np.select([wd.cls == 'context', holdout & (wd.y == 1), wd.t0 < b['T_EVAL'], wd.t0 < b['T_VAL'], wd.t0 < b['T_TEST']],
                     ['excluded', 'test', 'history', 'train', 'val'], 'test')
    wd['part'] = part
    wd.loc[(wd.part == 'test') & (wd.y == 1) & ~holdout, 'part'] = 'excluded'   # burst after T_TEST (none expected)
    logged_units = sorted(set(wd[wd.y == 1].unit.dropna()))        # coverage only (which units have logs), no scores
    if not final:
        wd = wd[~wd.part.isin(['test'])].reset_index(drop=True)
    meta = dict(logged_units=logged_units, attack_reads_labelled_by_fallback=fb, boundaries=b, sources=[s[0] for s in sources(None if final else b['T_TEST'])], object_requests=len(obj),
                object_requests_without_user=n_nouser,
                verdict_benign=obj[obj.lab.isna()].verdict.value_counts(dropna=False).to_dict(),
                verdict_attack=obj[obj.lab == 'attack'].verdict.value_counts(dropna=False).to_dict(),
                verdict_rec_benign=obj[obj.lab.isna()].verdict_rec.value_counts(dropna=False).to_dict(),
                verdict_rec_attack=obj[obj.lab == 'attack'].verdict_rec.value_counts(dropna=False).to_dict(),
                own_report_reads_unknown_raw_vs_rec=_own_report_unknown(obj))
    return wd, meta, ut


def _own_report_unknown(obj):
    """Benign report reads per source: share with raw verdict unknown, and share still unknown after recovery."""
    b = obj[obj.lab.isna() & (obj.kind == 'report')]
    if not len(b):
        return {}
    g = b.groupby(b.src.str[:9])
    return {k: dict(n=len(x), unknown_raw=round(float((x.verdict.fillna('unknown') == 'unknown').mean()), 3),
                    unknown_rec=round(float((x.verdict_rec == 'unknown').mean()), 3)) for k, x in g}


# ---------------------------------------------------------------- models -------------------------------------------------
def fit_score(model, hp, tr_all, cols, seed=0):
    """-> scorer(df) and scores of the training benign rows (for the deployable threshold)."""
    tr = tr_all[tr_all.y == 0]
    if model == 'XGBoost':
        from xgboost import XGBClassifier
        x = XGBClassifier(n_estimators=300, subsample=0.8, colsample_bytree=0.8, random_state=seed, n_jobs=4, eval_metric='aucpr',
                          scale_pos_weight=max(1.0, (tr_all.y == 0).sum() / max(1, tr_all.y.sum())), **hp)
        x.fit(tr_all[cols].values, tr_all.y.values)
        f = lambda d: x.predict_proba(d[cols].values)[:, 1]
        return f, f(tr)
    qt = QuantileTransformer(n_quantiles=200, output_distribution='uniform', random_state=seed).fit(tr[cols].values)
    a = qt.transform(tr[cols].values)
    sub = np.random.RandomState(seed).choice(len(a), min(len(a), FIT_CAP), replace=False)
    if model == 'IForest':
        m = IsolationForest(n_estimators=300, random_state=seed, n_jobs=4,
                            max_samples=min(hp['max_samples'], len(a)), max_features=hp['max_features']).fit(a)
    elif model == 'LOF':
        m = LocalOutlierFactor(novelty=True, **hp).fit(a[sub])
    else:
        m = OneClassSVM(**hp).fit(a[sub])
    f = lambda d: -m.score_samples(qt.transform(d[cols].values))
    return f, f(tr)


def metrics(s, d, thr):
    """Window-level metrics of scores s on frame d (y, cls, unit, t0, first_attack_ts), deployable threshold thr."""
    y = d.y.values; neg = s[y == 0]; pos = s[y == 1]
    flag = s > thr
    r = dict(n_pos=int(y.sum()), n_neg=int((y == 0).sum()))
    if y.sum() and (y == 0).sum():
        r.update(ROC=roc_auc_score(y, s), PR_AUC=average_precision_score(y, s))
        for q, k in ((0.99, 'R@1%FPR'), (0.999, 'R@0.1%FPR')):
            r[k] = float((pos > np.quantile(neg, q)).mean())
    r['recall'] = float(flag[y == 1].mean()) if y.sum() else np.nan
    r['FPR'] = float(flag[y == 0].mean()) if (y == 0).any() else np.nan
    att = d[y == 1].assign(flag=flag[y == 1])
    if len(att):
        u = att.groupby('unit').apply(lambda g: pd.Series(dict(
            hit=g.flag.any(), lat=((g[g.flag].t0.min() + W) - g.first_attack_ts.min()) / 60 if g.flag.any() else np.nan)))
        r['unit_recall'] = float(u.hit.mean()); r['units'] = len(u)
        r['latency_min_median'] = float(u.lat.median()) if u.hit.any() else np.nan
    nb = d[y == 0].assign(flag=flag[y == 0])
    if len(nb):
        f = nb[nb.flag].sort_values(['user', 't0'])
        days = max((nb.t0.max() - nb.t0.min() + W) / 86400, 1 / 24)
        # former count: consecutive flagged benign windows of a user = one alert
        episodes = int(((f.user != f.user.shift()) | (f.t0.diff() > STEP)).sum()) if len(f) else 0
        r['false_alert_episodes_per_day'] = episodes / days
        r['false_alerts_per_day'] = alerts_with_cooldown(f) / days
    for c in sorted(d[y == 0].cls.unique()):
        m = (d.cls.values == c) & (y == 0)
        r['FPR|' + c] = float(flag[m].mean())
    for col, tag in (('evidence', 'ev'), ('evidence_rec', 'evr')):
        if col in d:
            for e in EVIDENCE:
                m = (d[col].values == e) & (y == 0)
                r[f'FPR|{tag}:{e}'] = float(flag[m].mean()) if m.any() else np.nan
                ma = (d[col].values == e) & (y == 1)
                r[f'recall|{tag}:{e}'] = float(flag[ma].mean()) if ma.any() else np.nan
    return r


def alerts_with_cooldown(f):
    """Alerts raised by flagged benign windows f (sorted by user, t0): a user's alert silences that user for COOLDOWN s."""
    n = 0
    for _, t in f.groupby('user').t0:
        last = -np.inf
        for x in t.values:
            if x - last >= COOLDOWN:
                n += 1; last = x
    return n


STRICT_KEYS = ('unit_recall', 'false_alerts_per_day', 'false_alert_episodes_per_day', 'recall', 'FPR', 'latency_min_median')


def metrics2(s, d, s_fit):
    """metrics() at the main threshold (99th pct of the training benign scores) plus the headline numbers at a strict one
    (99.9th pct, suffix _strict). Both are fixed from training data only. s_fit None = a 0/1 rule (threshold 0.5)."""
    if s_fit is None:
        return metrics(s, d, 0.5)
    r = metrics(s, d, np.quantile(s_fit, .99))
    r2 = metrics(s, d, np.quantile(s_fit, .999))
    r.update({k + '_strict': r2.get(k, np.nan) for k in STRICT_KEYS})
    return r


def _groups(d):
    """Attack: one group per unit. Benign: one block per (user, hour), since sliding windows of a user overlap."""
    y = d.y.values
    units = d.unit.values
    pos = {u: np.where((y == 1) & (units == u))[0] for u in pd.unique(units[y == 1])}
    nb = d[y == 0]
    blocks = [ix.values for _, ix in nb.groupby([nb.user, (nb.t0 // 3600).astype(int)]).groups.items()] if len(nb) else []
    return list(pos.values()), blocks


def _resample(groups, rng):
    pos, blocks = groups
    pi = np.concatenate([pos[k] for k in rng.choice(len(pos), len(pos), replace=True)]) if pos else np.array([], int)
    ni = np.concatenate([blocks[k] for k in rng.choice(len(blocks), len(blocks), replace=True)])
    return pi, ni


def bootstrap(s, d, thr, reps=1000, seed=0):
    """95% CI of PR-AUC, unit recall and FPR: attack units and benign (user, hour) blocks resampled separately."""
    rng = np.random.RandomState(seed)
    d = d.reset_index(drop=True); g = _groups(d)
    out = collections.defaultdict(list)
    for _ in range(reps):
        ku = rng.choice(len(g[0]), len(g[0]), replace=True)
        pi = np.concatenate([g[0][k] for k in ku]); ni = _resample(g, rng)[1]
        yy = np.r_[np.ones(len(pi)), np.zeros(len(ni))]; ss = np.r_[s[pi], s[ni]]
        out['PR_AUC'].append(average_precision_score(yy, ss))
        out['unit_recall'].append(np.mean([(s[g[0][k]] > thr).any() for k in ku]))
        out['FPR'].append((s[ni] > thr).mean())
    return {f'{k}_CI': f'[{np.percentile(v, 2.5):.3f}, {np.percentile(v, 97.5):.3f}]' for k, v in out.items()}


def delta_pr_auc(s1, s2, d, reps=1000, seed=0):
    """Paired bootstrap of PR-AUC(s1) - PR-AUC(s2) on the same resamples (attack units, benign (user, hour) blocks)."""
    rng = np.random.RandomState(seed)
    d = d.reset_index(drop=True); g = _groups(d); y = d.y.values
    point = average_precision_score(y, s1) - average_precision_score(y, s2)
    v = []
    for _ in range(reps):
        pi, ni = _resample(g, rng)
        idx = np.r_[pi, ni]; yy = np.r_[np.ones(len(pi)), np.zeros(len(ni))]
        v.append(average_precision_score(yy, s1[idx]) - average_precision_score(yy, s2[idx]))
    lo, hi = np.percentile(v, [2.5, 97.5])
    return dict(delta_PR_AUC=point, CI_low=lo, CI_high=hi, excludes_0=bool(lo > 0 or hi < 0))


THIN = (0.0, 0.25, 0.5, 0.75, 0.9, 1.0)
THIN_REPS = 5


def _split(col):
    return [x.split('|') if isinstance(x, str) and x else [] for x in col]


def thin(d, masked):
    """PDP evidence thinned per OBJECT (the BFF never learned the grant of that object): all its owner/foreign verdicts
    become unknown, and the log-derived memory cannot recover it either (no owner verdict ever reached the logs)."""
    d = d.copy()
    for sfx in ('', '_rec'):
        fr, ow = _split(d['foreign_reqs' + sfx]), _split(d['owner_reqs' + sfx])
        d['pdp_foreign_any' + sfx] = [float(any(o not in masked for o in r)) for r in fr]
        lost = np.array([sum(o in masked for o in a) + sum(o in masked for o in b) for a, b in zip(fr, ow)], dtype=int)
        d['pdp_unknown_count' + sfx] = d['pdp_unknown_count' + sfx].values + lost
    return with_evidence(d)


def cascade(ml_te, te, ml_fit, fit, rec):
    """Rule + ML. foreign -> alert (score BIG); every object read with an owner verdict -> no alert (-BIG); windows with
    unknown evidence -> ML score. s_fit = ML scores of the training benign windows routed to the ML part (all training
    benign if fewer than 50 are routed), so the 99th / 99.9th pct threshold is the FP budget of the routed traffic."""
    fc, uc = ('pdp_foreign_any_rec', 'pdp_unknown_count_rec') if rec else ('pdp_foreign_any', 'pdp_unknown_count')
    s = np.where(te[fc].values > 0, BIG, np.where(te[uc].values > 0, ml_te, -BIG))
    routed = ((fit[fc] == 0) & (fit[uc] > 0) & (fit.y == 0)).values
    s_fit = ml_fit[routed] if routed.sum() >= 50 else ml_fit[(fit.y == 0).values]
    return s, s_fit


def cascades(fit, te, hp, models):
    """-> {name|model: (scores on te, s_fit)} for CASCADE (raw verdicts) and CASCADE_rec (recovered verdicts)."""
    out = {}
    for mn in models:
        fn, _ = fit_score(mn, hp[f'{CASCADE_SET}|{mn}'], fit, SETS[CASCADE_SET])
        ml_fit, ml_te = fn(fit), fn(te)
        for name, rec in (('CASCADE', False), ('CASCADE_rec', True)):
            out[f'{name}|{mn}'] = cascade(ml_te, te, ml_fit, fit, rec)
    return out


def thinning(fit, te, hp, models):
    """Rule vs model with PDP features vs model without them, as PDP evidence disappears (phụ lục 17/11, Bước 4).
    Train and test are thinned alike (evidence availability is a property of the deployment). Per level: THIN_REPS random
    masks over the distinct objects of fit+test; mean and sd reported."""
    objs = sorted(set(o for fo in pd.concat([fit.foreign_objs, te.foreign_objs, fit.foreign_objs_rec, te.foreign_objs_rec]).dropna()
                      for o in fo.split('|') if o))
    ml = {}
    for mn in models:                                    # the cascade's ML part uses no PDP feature: fit once
        fn, _ = fit_score(mn, hp[f'{CASCADE_SET}|{mn}'], fit, SETS[CASCADE_SET])
        ml[mn] = (fn(fit), fn(te))
    rows = []
    for p in THIN:
        for rep in range(THIN_REPS if 0 < p < 1 else 1):
            rng = np.random.RandomState(7000 + rep)
            masked = set(np.array(objs)[rng.rand(len(objs)) < p]) if p < 1 else set(objs)
            f2, t2 = thin(fit, masked), thin(te, masked)
            for rn, rf in RULES.items():
                rows.append(dict(p_masked=p, rep=rep, set='RULE', model=rn, **metrics(rf(t2), t2, 0.5)))
            for mn in models:
                for name, rec in (('CASCADE', False), ('CASCADE_rec', True)):
                    s, s_fit = cascade(ml[mn][1], t2, ml[mn][0], f2, rec)
                    rows.append(dict(p_masked=p, rep=rep, set=name, model=mn, **metrics(s, t2, np.quantile(s_fit, .99))))
            for mn in models:
                for sn in ('A+UOP', 'A+UOP_rec', 'A+UOP_noPDP', 'A'):
                    if sn not in ('A+UOP', 'A+UOP_rec') and rep > 0:
                        continue                                     # no PDP feature: independent of the mask
                    fn, s_fit = fit_score(mn, hp[f'{sn}|{mn}'], f2, SETS[sn])
                    rows.append(dict(p_masked=p, rep=rep, set=sn, model=mn, **metrics(fn(t2), t2, np.quantile(s_fit, .99))))
        log('thinning', p, 'done')
    r = pd.DataFrame(rows)
    cols = [c for c in ('unit_recall', 'false_alerts_per_day', 'false_alert_episodes_per_day', 'PR_AUC', 'recall', 'FPR')
            if c in r.columns]
    agg = r.groupby(['set', 'model', 'p_masked'])[cols].agg(['mean', 'std']).round(3)
    agg.columns = [f'{a}_{b}' for a, b in agg.columns]
    return r, agg.reset_index()


def deltas(scores, d, models):
    rows = []
    for mn in models:
        for a, b in (('A+UOP_noPDP', 'A'), ('A+UOP', 'A'), ('A+UOP', 'RULE|pdp_foreign'), ('A+UOP', 'RULE|pdp_foreign_or_unknown')):
            s2 = scores[b] if b.startswith('RULE') else scores[f'{b}|{mn}']
            rows.append(dict(model=mn, compare=f'{a} - {b}', **delta_pr_auc(scores[f'{a}|{mn}'], s2, d)))
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- commands -----------------------------------------------
def mdt(df, index=True):
    return '```\n' + df.to_string(index=index) + '\n```'


def summary_counts(wd):
    t = wd.groupby(['part', 'cls']).size().unstack(0).fillna(0).astype(int)
    u = wd[wd.y == 1].groupby(['part', 'group']).unit.nunique().unstack(0).fillna(0).astype(int)
    return t, u


def cmd_audit(final=False):
    wd, meta, ut = build(final)
    t, u = summary_counts(wd)
    print(json.dumps({k: v for k, v in meta.items() if k != 'logged_units'}, indent=1, default=str))
    print('\nwindows per class x partition\n' + t.to_string())
    print('\nattack units with >= 1 logged attack window\n' + u.to_string())
    miss = ut[~ut.unit.isin(meta['logged_units'])]
    print(f'\nattack units without logs in the current sources: {len(miss)} / {len(ut)}')
    print(miss.groupby('group').size().to_string())
    bad = wd[(wd.y == 0) & (wd.pdp_foreign_any > 0) & (wd.part != 'test')]
    print(f'\nsanity: non-attack windows with PDP verdict foreign (train/val/history): {len(bad)}')
    if len(bad):
        print(bad.groupby('cls').size().to_string())
    return wd


def cmd_dev():
    out = OUT / 'dev'; out.mkdir(parents=True, exist_ok=True)
    wd, meta, ut = build(final=False)
    assert not (wd.part == 'test').any()
    tr_all = wd[wd.part == 'train'].reset_index(drop=True)
    va = wd[wd.part == 'val'].reset_index(drop=True)
    t, u = summary_counts(wd)
    log(f'train {len(tr_all)} windows ({int(tr_all.y.sum())} attack) | val {len(va)} ({int(va.y.sum())} attack)')
    rows = []
    for rn, rf in RULES.items():
        rows.append(dict(set='RULE', model=rn, hp='{}', **metrics2(rf(va), va, None)))
    for f in UOP + A:
        s_tr = tr_all[tr_all.y == 0][f].values.astype(float)
        rows.append(dict(set='single', model=f, hp='{}', **metrics2(va[f].values.astype(float), va, s_tr)))
    for sn, cols in SETS.items():
        for mn, grid in GRID.items():
            for hp in grid:
                fn, s_tr = fit_score(mn, hp, tr_all, cols)
                rows.append(dict(set=sn, model=mn, hp=json.dumps(hp), **metrics2(fn(va), va, s_tr)))
            log(sn, mn, 'done')
    res = pd.DataFrame(rows)
    res.to_csv(out / 'results_val.csv', index=False)
    ml = res[res.set.isin(SETS)]
    best = ml.sort_values(['PR_AUC', 'recall', 'FPR'], ascending=[False, False, True]).groupby(['set', 'model'], sort=False).head(1)
    prim = best[best.set == PRIMARY_SET].iloc[0]
    prim = best[(best.set == PRIMARY_SET) & (best.model == 'XGBoost')].iloc[0]          # supervised model of the proposal
    best_u = best[(best.set == PRIMARY_SET) & (best.model != 'XGBoost')].iloc[0]        # kept for transparency only
    sel = dict(declared='2026-12-03', amended='2026-12-04 (amendment 2: primary unsupervised = LOF)',
               boundaries=meta['boundaries'], sets=SETS, primary_set=PRIMARY_SET, base_set=BASE_SET,
               primary_model=prim.model, primary_unsupervised=PRIMARY_UNSUP, best_unsupervised_by_val_pr_auc=best_u.model,
               cascade_models=list(CASCADE_MODELS),
               hp={f'{r.set}|{r.model}': json.loads(r.hp) for r in best.itertuples()},
               dev_code_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    (OUT / 'selection.json').write_text(json.dumps(sel, indent=1))
    models = list(dict.fromkeys([PRIMARY_UNSUP, prim.model]))
    scores = {f'RULE|{rn}': rf(va) for rn, rf in RULES.items()}
    for sn in ('A', 'A+UOP', 'A+UOP_noPDP'):
        for mn in models:
            scores[f'{sn}|{mn}'] = fit_score(mn, sel['hp'][f'{sn}|{mn}'], tr_all, SETS[sn])[0](va)
    dl = deltas(scores, va, models)
    cas = pd.DataFrame([dict(set=k.split('|')[0], model=k.split('|')[1], hp='{}', **metrics2(s, va, s_fit))
                        for k, (s, s_fit) in cascades(tr_all, va, sel['hp'], list(CASCADE_MODELS)).items()])
    cas.to_csv(out / 'cascade_val.csv', index=False)
    _, th = thinning(tr_all, va, sel['hp'], list(CASCADE_MODELS))
    dl.to_csv(out / 'delta_val.csv', index=False); th.to_csv(out / 'thinning_val.csv', index=False)
    pd.set_option('display.width', 250); pd.set_option('display.max_columns', 40)
    keep = ['set', 'model', 'hp', 'unit_recall', 'false_alerts_per_day', 'false_alert_episodes_per_day', 'latency_min_median',
            'unit_recall_strict', 'false_alerts_per_day_strict', 'PR_AUC', 'ROC', 'R@1%FPR', 'recall', 'FPR'] + \
           [c for c in res.columns if c.startswith(('FPR|HB', 'FPR|ev:', 'FPR|evr:'))]
    ev_n = va.groupby(['evidence', 'evidence_rec', 'y']).size().unstack(fill_value=0)
    cas_keep = [c for c in keep if c in cas.columns] + [c for c in cas.columns if c.startswith(('recall|ev', 'recall|evr'))]
    rule_cas = pd.concat([res[res.set == 'RULE'], cas])
    md = ['# Dev (train/val) — campaign v8 env2', '', f'Sources: {", ".join(meta["sources"])}', '',
          '## Windows per class x partition', '', mdt(t), '', '## Burst units per partition', '', mdt(u), '',
          f'## Best hyper-parameters per (set, model), val; primary = {PRIMARY_SET} / {prim.model} (unsupervised: {PRIMARY_UNSUP}; best val PR-AUC: {best_u.model})', '',
          mdt(best[keep].round(3), False), '', '## Rules and single features (val)', '',
          mdt(res[res.set.isin(['RULE', 'single'])][keep].round(3), False), '',
          '## Evidence recovery: own-report reads unknown before / after log-derived ownership memory (per source)', '',
          '```\n' + json.dumps(meta['own_report_reads_unknown_raw_vs_rec'], indent=1) + '\n```', '',
          '## Val windows by evidence state, raw x recovered (columns: y)', '', mdt(ev_n), '',
          f'## Rules vs cascade (rule + {CASCADE_SET} model on unknown-evidence windows), val', '',
          mdt(rule_cas[cas_keep].round(3), False), '',
          '## Paired bootstrap ΔPR-AUC (val; code check only, val has few attacks)', '', mdt(dl.round(3), False), '',
          '## Evidence thinning (val; code check only)', '', mdt(th, False)]
    (out / 'summary.md').write_text('\n'.join(md) + '\n')
    print('\n'.join(md))


def cmd_final():
    out = OUT / 'final'
    marker = out / 'DONE'
    if marker.exists():
        sys.exit(f'final evaluation already ran ({marker.read_text().strip()}); it runs once by design')
    sel = json.loads((OUT / 'selection.json').read_text())
    out.mkdir(parents=True, exist_ok=True)
    wd, meta, ut = build(final=True)
    fit = wd[wd.part.isin(['train', 'val'])].reset_index(drop=True)          # refit on train + val, frozen hyper-parameters
    te = wd[wd.part == 'test'].reset_index(drop=True)
    variants = sorted(te[te.y == 1].cls.unique())
    rows, scores = [], {}

    def add(sn, mn, s, s_fit, ci):
        thr = np.quantile(s_fit, .99) if s_fit is not None else 0.5
        base = dict(set=sn, model=mn)
        r = dict(base, subset='all', **metrics2(s, te, s_fit))
        if ci:
            r.update(bootstrap(s, te, thr))
        rows.append(r)
        for v in variants:                                                   # one attack variant vs all test benign
            m = (te.y == 0) | (te.cls == v)
            rows.append(dict(base, subset=v, **metrics2(s[m.values], te[m].reset_index(drop=True), s_fit)))
        scores[f'{sn}|{mn}'] = s

    for rn, rf in RULES.items():
        add('RULE', rn, rf(te), None, True)
    for f in UOP + A:
        add('single', f, te[f].values.astype(float), fit[fit.y == 0][f].values.astype(float), False)
    for sn, cols in sel['sets'].items():
        for mn in GRID:
            fn, s_fit = fit_score(mn, sel['hp'][f'{sn}|{mn}'], fit, cols)
            add(sn, mn, fn(te), s_fit, True)
            log(sn, mn, 'done')
    models = list(dict.fromkeys([sel['primary_unsupervised'], sel['primary_model']]))
    cmodels = list(sel.get('cascade_models', CASCADE_MODELS))
    for k, (s, s_fit) in cascades(fit, te, sel['hp'], cmodels).items():
        add(k.split('|')[0], k.split('|')[1], s, s_fit, True)
    res = pd.DataFrame(rows)
    res.to_csv(out / 'results_test.csv', index=False)
    dl = deltas(scores, te, models)
    for v in variants:                                                       # Δ per unseen variant too
        m = ((te.y == 0) | (te.cls == v)).values
        dv = deltas({k: x[m] for k, x in scores.items()}, te[m].reset_index(drop=True), models)
        dl = pd.concat([dl, dv.assign(subset=v)])
    dl['subset'] = dl.get('subset', pd.Series(index=dl.index, dtype=object)).fillna('all')
    dl.to_csv(out / 'delta_test.csv', index=False)
    th_raw, th = thinning(fit, te, sel['hp'], cmodels)
    th_raw.to_csv(out / 'thinning_test_raw.csv', index=False); th.to_csv(out / 'thinning_test.csv', index=False)
    crit = []
    for mn in models:                                                        # Mục 7 of the proposal
        r_all = res[(res.set == sel['primary_set']) & (res.model == mn) & (res.subset == 'all')].iloc[0]
        crit.append(dict(model=mn, criterion='recall >= 0.80 at 1% FPR (all test)', value=r_all['R@1%FPR'],
                         passed=r_all['R@1%FPR'] >= 0.80))
        for v in variants:
            r_v = res[(res.set == sel['primary_set']) & (res.model == mn) & (res.subset == v)].iloc[0]
            crit.append(dict(model=mn, criterion=f'recall >= 0.70 at 1% FPR, unseen {v}', value=r_v['R@1%FPR'],
                             passed=r_v['R@1%FPR'] >= 0.70))
        for cmp in ('A+UOP_noPDP - A', 'A+UOP - A'):
            d1 = dl[(dl.model == mn) & (dl['compare'] == cmp) & (dl.subset == 'all')].iloc[0]
            crit.append(dict(model=mn, criterion=f'ΔPR-AUC ({cmp}) CI95 excludes 0',
                             value=f'{d1.delta_PR_AUC:.3f} [{d1.CI_low:.3f}, {d1.CI_high:.3f}]', passed=d1.excludes_0))
    crit = pd.DataFrame(crit); crit.to_csv(out / 'criteria_muc7.csv', index=False)
    te.assign(**{k: v for k, v in scores.items()}).to_csv(out / 'test_windows_scores.csv.gz', index=False)
    t, u = summary_counts(wd)
    allr = res[res.subset == 'all']
    keep = ['set', 'model', 'unit_recall', 'unit_recall_CI', 'false_alerts_per_day', 'false_alert_episodes_per_day',
            'latency_min_median', 'unit_recall_strict', 'false_alerts_per_day_strict', 'PR_AUC', 'PR_AUC_CI', 'ROC', 'R@1%FPR',
            'R@0.1%FPR', 'recall', 'FPR', 'FPR_CI'] + [c for c in res.columns if c.startswith(('FPR|HB', 'FPR|ev:', 'FPR|evr:'))]
    keep = [c for c in keep if c in res.columns]
    md = ['# Final test — campaign v8 env2', '', f'Primary: {sel["primary_set"]} vs {sel["base_set"]}, model {sel["primary_model"]}, unsupervised {sel["primary_unsupervised"]}',
          f'Sources: {", ".join(meta["sources"])}', '', '## Windows per class x partition', '', mdt(t), '',
          '## Attack units per partition', '', mdt(u), '', '## All test windows (headline: unit recall and false alerts per day; '
          'main threshold = 99th pct, strict = 99.9th pct of the training benign scores)', '',
          mdt(allr[keep].round(3), False), '']
    for v in variants:
        md += [f'## {v} vs all test benign', '',
               mdt(res[(res.subset == v) & res.set.isin(list(sel['sets']) + ['RULE', 'CASCADE', 'CASCADE_rec'])][
                   ['set', 'model', 'unit_recall', 'latency_min_median', 'unit_recall_strict', 'PR_AUC', 'R@1%FPR',
                    'R@0.1%FPR']]
                   .round(3), False), '']
    evc = ['set', 'model'] + [c for c in res.columns if c.startswith(('FPR|ev', 'recall|ev'))]
    ev_n = te.groupby(['evidence', 'evidence_rec', 'y']).size().unstack(fill_value=0).rename(columns={0: 'benign', 1: 'attack'})
    md += ['## By evidence state of the window (complete / partial / missing PDP owner-foreign verdicts; ev = raw, '
           'evr = after log-derived ownership recovery)', '', mdt(ev_n), '',
           '```\n' + json.dumps(meta['own_report_reads_unknown_raw_vs_rec'], indent=1) + '\n```', '',
           mdt(allr[evc].round(3), False), '']
    md += ['## Paired bootstrap ΔPR-AUC (1000 reps)', '', mdt(dl.round(3), False), '',
           '## Evidence thinning: PDP `foreign` hidden for a fraction of objects (train and test alike)', '', mdt(th, False), '',
           '## Proposal Mục 7 criteria (primary feature set)', '', mdt(crit, False), '']
    (out / 'summary.md').write_text('\n'.join(md) + '\n')
    marker.write_text(f'{time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())} selection_sha256='
                      f'{hashlib.sha256((OUT / "selection.json").read_bytes()).hexdigest()}\n')
    print('\n'.join(md))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('command', choices=['audit', 'dev', 'final'])
    a = p.parse_args()
    {'audit': cmd_audit, 'dev': cmd_dev, 'final': cmd_final}[a.command]()


if __name__ == '__main__':
    main()
