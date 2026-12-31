#!/usr/bin/env python3
"""Shadow-mode BOLA scorer: history rule + saved model, alert only, never blocks.

  python train/shadow.py live   --loki http://localhost:13100 [--analyzer http://localhost:18093]
  python train/shadow.py replay --campaign results/campaign-h5b-20261213T0827Z [--check H5b] [--speed 0.2]

live   : every minute pulls new OPA/Envoy logs from Loki (same verified exporter as data collection) and scores new windows.
replay : feeds an exported campaign through the same code, in time order. It is an OFFLINE replay, not live detection.
Windows and features come from the training code (ml/uop_v8.py, ml/h5_v1.py); --check compares them with the training file.
"""
import argparse, json, shutil, sys, tempfile, time, urllib.request
from pathlib import Path
from unittest.mock import patch

import joblib, numpy as np, pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'ml'), str(ROOT/'tests'), str(ROOT/'train')]
import uop_v8 as u
import h5_v1 as h

COOLDOWN = u.COOLDOWN                     # 900 s: one alert per user per 15 min (a rule alert may follow a model-only one)
OVERLAP = 60                              # s re-read each cycle: a request's OPA and Envoy lines arrive at different times
OBJ_COLS = ['rid', 'src', 'ts', 'kind', 'obj', 'verdict', 'pdp_deny', 'bytes', 'code', 'user']
HTTP_COLS = ['req_id', 'user', 'ts', 'method', 'path', 'code', 'bytes', 'rt', 'src']


def history_columns(obj):
    """First-touch and popularity from EARLIER requests only; labels and ownership are unknown here and not model inputs."""
    df = obj[obj.user.notna()].sort_values('ts').reset_index(drop=True)
    seen, users, new, pop = set(), {}, [], []
    for r in df.itertuples():
        new.append((r.user, r.obj) not in seen)
        pop.append(len(users.get(r.obj, set()) - {r.user}))
        seen.add((r.user, r.obj)); users.setdefault(r.obj, set()).add(r.user)
    df['pair_new'], df['popularity'] = new, pop
    df['owner_pair_new'], df['cross'], df['owner'] = False, False, None
    df['ok'] = pd.to_numeric(df.code, errors='coerce').between(200, 299)
    df['verdict_rec'] = u.recover_verdicts(df)
    for c in ('lab', 'unit', 'hb', 'scen'):
        df[c] = None
    return df


def score(obj, http, bundle, after, until):
    """Windows ending in (after, until] with rule flag, model score and alert flags."""
    df = history_columns(obj)
    if df.empty:
        return pd.DataFrame(), df
    wd = h.add_popularity(df, u.uop_windows(df))
    end = wd.win * u.STEP
    k = bundle['k']
    if k == 1:                                   # k = 2 needs the previous window too: filter after scoring
        wd = wd[(end > after) & (end <= until)].reset_index(drop=True)
    if wd.empty:
        return wd, df
    fa = u.a_features(http, wd)
    wd = wd.merge(fa, on=['user', 'win'], how='left') if len(fa) else wd.assign(**{c: 0.0 for c in u.A})
    wd[u.A] = wd[u.A].fillna(0.0)
    m = bundle['model']
    wd['score'] = m.predict_proba(wd[bundle['features']].values.astype(float))[:, 1]
    new = wd.new_user_object_pair_count > 0
    wd['rule'] = new & (wd.new_obj_popularity >= 1)
    flag = (wd.score > bundle['threshold']).values
    if k == 2:                                   # same as train.Part.apply: flagged here AND in the previous window of the same user
        o = np.lexsort((wd.win.values, wd.user.astype(str).values))
        s_ = wd.iloc[o]
        follows = ((s_.user == s_.user.shift()) & (s_.win - s_.win.shift() == 1)).values
        a = flag[o]
        flag = np.zeros(len(flag), bool)
        flag[o] = a & np.r_[False, a[:-1]] & follows
    wd['model_only'] = new & ~wd.rule & flag
    if k == 2:
        end = wd.win * u.STEP
        keep = ((end > after) & (end <= until)).values
        wd = wd[keep].reset_index(drop=True)
    return wd, df


class Alerter:
    def __init__(self, out, analyzer=None):
        self.path, self.analyzer, self.last = out/'alerts.jsonl', analyzer, {}
        out.mkdir(parents=True, exist_ok=True)
        if self.path.exists():                       # keep the cooldown across restarts
            for a in map(json.loads, open(self.path)):
                self.last[a['entity']] = (a['window_end'], a['severity'])

    def handle(self, wd, df, note=''):
        for r in wd[wd.rule | wd.model_only].sort_values(['win', 'user']).itertuples():
            end = r.win * u.STEP
            level = 'high' if r.rule else 'medium'
            prev = self.last.get(r.user)
            if prev and end - prev[0] < COOLDOWN and not (level == 'high' and prev[1] == 'medium'):
                continue
            self.last[r.user] = (end, level)
            s = df[(df.user == r.user) & (df.ts >= end - u.W) & (df.ts < end) & df.pair_new]
            ev = [f'{x.kind} {x.obj}: first time for this user, {x.popularity} other user(s) used it before, '
                  f'request_id={x.rid}, PDP verdict={x.verdict}' for x in s.itertuples()]
            why = 'history rule' if r.rule else 'model only (object nobody else used yet)'
            a = dict(severity=level, attack_type='bola', entity=r.user, window_start=float(end - u.W), window_end=float(end),
                     summary=f'Possible BOLA by {r.user}: {why}, model score {r.score:.2f}',
                     model_id='XGBoost-rule_ML', score_id=f'{r.user}:{r.win}', evidence=ev[:20])
            with open(self.path, 'a') as f:
                f.write(json.dumps(a) + '\n')
            stamp = time.strftime('%d/%m %H:%M', time.gmtime(end))
            print(f'{stamp}Z  {level.upper():6s} {r.user:10s} score={r.score:.2f}  {why}{note(r) if note else ""}', flush=True)
            if self.analyzer:
                try:
                    req = urllib.request.Request(self.analyzer.rstrip('/') + '/alerts', json.dumps(a).encode(),
                                                 {'Content-Type': 'application/json'})
                    urllib.request.urlopen(req, timeout=10).read()
                except OSError as e:
                    print('  incident-analyzer not reached:', e, flush=True)


def merge(old, new, key):
    if not len(new):
        return old
    both = new if not len(old) else pd.concat([old, new], ignore_index=True)
    # a request seen twice (overlap, adjacent pieces): keep the first copy, as training did, unless it lacks the Envoy fields
    both = both.iloc[np.argsort(both.bytes.isna().values, kind='stable')]
    return both.drop_duplicates(key, keep='first').sort_values('ts', kind='stable').reset_index(drop=True)


def replay(a, bundle, out):
    dirs = sorted(p.parent for p in Path(a.campaign).rglob('opa.jsonl.gz'))
    if not dirs:
        sys.exit(f'no opa.jsonl.gz under {a.campaign}')
    u.OUT = Path(tempfile.mkdtemp(prefix='shadow-'))
    obj, http = pd.DataFrame(columns=OBJ_COLS), pd.DataFrame(columns=HTTP_COLS)
    for n, d in enumerate(dirs):
        o, hh = u.extract_source(f'{n:04d}-{d.name}', d)
        obj, http = merge(obj, o, 'rid'), merge(http, hh, 'req_id')
    shutil.rmtree(u.OUT)
    t0 = time.time()
    wd, df = score(obj, http, bundle, 0, float('inf'))
    print(f'{len(dirs)} export pieces, {len(obj)} object requests, {len(wd)} windows scored in {time.time() - t0:.0f} s')

    truth = None
    if a.check:
        import train as T
        d = T.load()[0]
        d = d[d.camp == a.check]
        truth = d.set_index(['user', 'win'])
        both = wd.merge(d, on=['user', 'win'], suffixes=('', '_train'))
        diff = [c for c in bundle['features'] + ['new_obj_popularity']       # the rule input too
                if not np.allclose(both[c].astype(float), both[c + '_train'].astype(float), rtol=1e-6, atol=1e-6)]
        print(f'parity with training file: {len(both)} of {len(d)} windows matched; features that differ: {diff or "none"}')
        key = list(zip(wd.user, wd.win))
        wd['split'] = [truth.split.get(k, 'not in file') for k in key]
        wd['unit'] = [truth.unit.get(k) if k in truth.index else None for k in key]
        wd['y'] = [int(truth.y.get(k, 0)) for k in key]

    def note(r):
        return f'   [{"ATTACK " + str(r.unit) if r.y else "no attack"} | {"left out of training file" if r.split == "not in file" else r.split}]' if truth is not None else ''

    alerter = Alerter(out, a.analyzer)
    for _, g in wd[wd.rule | wd.model_only].groupby('win', sort=True):
        alerter.handle(g, df, note)
        time.sleep(a.speed)
    if truth is not None:
        print('\nSummary by data split (only "test" blocks were never used to fit or tune the model):')
        for split, g in wd[wd.y == 1].groupby('split'):
            hit = g.assign(f=g.rule | g.model_only).groupby('unit')[['rule', 'f']].any()
            print(f'  {split:6s} attack units caught: rule {int(hit.rule.sum())}/{len(hit)}, rule+model {int(hit.f.sum())}/{len(hit)}')


def live(a, bundle, out):
    import campaign_chunks_v7 as v7, campaign_chunks_v8 as v8
    u.OUT = out/'work'
    state = out/'state'; state.mkdir(parents=True, exist_ok=True)
    fo, fh = state/'obj.csv.gz', state/'http.csv.gz'
    obj = pd.read_csv(fo, dtype={'obj': str, 'code': str}) if fo.exists() else pd.DataFrame(columns=OBJ_COLS)
    http = pd.read_csv(fh, dtype={'code': str}) if fh.exists() else pd.DataFrame(columns=HTTP_COLS)
    saved = json.loads((state/'clock.json').read_text()) if (state/'clock.json').exists() else None
    now = time.time()
    start = saved['start'] if saved else now - a.backfill * 60
    read_to = saved['read_to'] if saved else start
    scored_to = saved['scored_to'] if saved else start
    alerter = Alerter(out, a.analyzer)
    print(f'shadow mode: alerts start once {a.warmup} min of history exist; nothing is blocked', flush=True)
    while True:
        until = min(time.time() - a.lag, read_to + 1800)
        if until - read_to >= 5:
            piece = out/'piece'
            shutil.rmtree(piece, ignore_errors=True)
            try:
                with patch.object(v7, 'scrub', v8.scrub_v8):
                    audit = v7.safe_export(a.loki, read_to - OVERLAP, until, piece)
                if audit.get('passed') is not True:
                    raise ValueError(f'incomplete export: {audit}')
                o, hh = u.extract_source(f'live-{int(until)}', piece)
                obj, http = merge(obj, o, 'rid'), merge(http, hh, 'req_id')
                read_to = until
                shutil.rmtree(u.OUT, ignore_errors=True)
            except (ValueError, OSError, v7.ServiceUnavailable) as e:
                why = str(e.__cause__ or e)
                if 'stream empty' in why and time.time() - until > 600:
                    read_to = until                   # an old quiet period: nothing will arrive for it any more
                else:                                 # Loki unreachable or recent quiet period: retry, do not advance
                    print(time.strftime('%H:%M:%S'), 'export failed, will retry:', why[:200], flush=True)
                    if a.once:
                        return
                    time.sleep(a.retry)
            end = int(read_to // u.STEP) * u.STEP
            if end > scored_to:
                t0 = time.time()
                wd, df = score(obj, http, bundle, max(scored_to, start + a.warmup * 60), end)
                if len(wd):
                    alerter.handle(wd, df)
                    print(time.strftime('%H:%M:%S'), f'{len(wd)} windows scored in {time.time() - t0:.1f} s', flush=True)
                scored_to = end
            # write aside then rename: a kill in the middle never leaves a truncated state file
            clock = json.dumps(dict(start=start, read_to=read_to, scored_to=scored_to))
            for path, write in ((fo, lambda t: obj.to_csv(t, index=False, compression='gzip')),
                                (fh, lambda t: http.to_csv(t, index=False, compression='gzip')),
                                (state/'clock.json', lambda t: t.write_text(clock))):
                tmp = path.with_name(path.name + '.tmp'); write(tmp); tmp.replace(path)
        if a.once:
            return
        if time.time() - a.lag - read_to < 60:
            time.sleep(60)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('mode', choices=['live', 'replay'])
    p.add_argument('--model', default=str(ROOT/'train/models/XGBoost-rule_ML.joblib'))
    p.add_argument('--out', help='default: results/shadow/<mode>-<time>; reuse it in live mode to keep the history')
    p.add_argument('--analyzer', help='incident-analyzer base URL; omit to only write alerts.jsonl')
    p.add_argument('--campaign', help='replay: directory holding exported opa.jsonl.gz / envoy.jsonl.gz pieces')
    p.add_argument('--check', help='replay: camp name in the training file (env1, env2, H5, H5b, v1120)')
    p.add_argument('--speed', type=float, default=0.0, help='replay: seconds to pause per scored minute that alerts')
    p.add_argument('--loki', default='http://localhost:13100')
    p.add_argument('--warmup', type=int, default=60, help='live: minutes of history before alerting')
    p.add_argument('--backfill', type=int, default=180, help='live, first start: minutes of past logs to load as history')
    p.add_argument('--lag', type=int, default=30, help='live: seconds to wait for late log lines')
    p.add_argument('--retry', type=int, default=30, help='live: seconds to wait after a failed export')
    p.add_argument('--once', action='store_true', help='live: one cycle, then exit')
    a = p.parse_args()
    out = Path(a.out or ROOT/f'results/shadow/{a.mode}-{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}')
    bundle = joblib.load(a.model)
    assert bundle['mode'] == 'rule+ML' and bundle['k'] in (1, 2), 'this scorer implements rule+ML with k=1 or 2'
    if a.mode == 'replay':
        if not a.campaign:
            sys.exit('replay needs --campaign')
        replay(a, bundle, out)
    else:
        live(a, bundle, out)
    print('alerts ->', out/'alerts.jsonl')
