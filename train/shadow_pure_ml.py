#!/usr/bin/env python3
"""Shadow-mode Pure ML BOLA scorer: NO hard history rule, NO hard new-object gate, alert only (never blocks).

Supports two-tier alert budgets calibrated via OOF in `train/pure_ml.py`:
  - HIGH   (budget <= 1 false alert/day)
  - MEDIUM (budget <= 5 false alerts/day)

Usage:
  /home/usr_23521231_gm_uit_edu_vn/ml-venv/bin/python train/shadow_pure_ml.py live \
      --model train/pure_ml/models/RandomForest_18f_hard_neg.joblib \
      --loki http://localhost:13100 [--analyzer http://localhost:18093] [--out results/shadow/h7-live]
"""
import argparse, json, shutil, sys, tempfile, time, urllib.request
from pathlib import Path
from unittest.mock import patch

import joblib, numpy as np, pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'ml'), str(ROOT/'tests'), str(ROOT/'train')]
import uop_v8 as u
import h5_v1 as h
from shadow import COOLDOWN, OVERLAP, OBJ_COLS, HTTP_COLS, history_columns, merge


def apply_k(wd, raw_flag, k):
    flag = np.asarray(raw_flag, dtype=bool)
    if k == 1 or len(flag) == 0:
        return flag
    o = np.lexsort((wd.win.values, wd.user.astype(str).values))
    s_ = wd.iloc[o]
    follows = ((s_.user == s_.user.shift()) & (s_.win - s_.win.shift() == 1)).values
    a = flag[o]
    out = np.zeros(len(flag), bool)
    out[o] = a & np.r_[False, a[:-1]] & follows
    return out


def score_pure_ml(obj, http, bundle, after, until):
    """Score ALL windows ending in (after, until] with Pure ML (no hard rule, no hard new gate)."""
    df = history_columns(obj)
    if df.empty:
        return pd.DataFrame(), df
    wd = h.add_popularity(df, u.uop_windows(df))
    if wd.empty:
        return wd, df
    fa = u.a_features(http, wd)
    wd = wd.merge(fa, on=['user', 'win'], how='left') if len(fa) else wd.assign(**{c: 0.0 for c in u.A})
    wd[u.A] = wd[u.A].fillna(0.0)

    m = bundle['model']
    X = wd[bundle['features']].values.astype(float)
    sc = m.predict_proba(X)[:, 1]
    wd['score'] = sc

    b_hi = bundle['budgets'][1.0]
    b_md = bundle['budgets'][5.0]
    wd['alert_high'] = apply_k(wd, sc > b_hi['thr'], b_hi['k'])
    wd['alert_med'] = apply_k(wd, sc > b_md['thr'], b_md['k']) & ~wd['alert_high']
    # Telemetry only (NOT used to trigger or suppress alerts)
    wd['rule_ref'] = (wd.new_user_object_pair_count > 0) & (wd.new_obj_popularity >= 1)

    end = wd.win * u.STEP
    keep = ((end > after) & (end <= until)).values
    return wd[keep].reset_index(drop=True), df


class PureMLAlerter:
    def __init__(self, out, model_id, analyzer=None):
        self.path = out/'alerts.jsonl'
        self.model_id = model_id
        self.analyzer = analyzer
        self.last = {}
        out.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            for a in map(json.loads, open(self.path)):
                self.last[a['entity']] = (a['window_end'], a['severity'])

    def handle(self, wd, df):
        hits = wd[wd.alert_high | wd.alert_med].sort_values(['win', 'user'])
        for r in hits.itertuples():
            end = r.win * u.STEP
            level = 'high' if r.alert_high else 'medium'
            prev = self.last.get(r.user)
            if prev and end - prev[0] < COOLDOWN and not (level == 'high' and prev[1] == 'medium'):
                continue
            self.last[r.user] = (end, level)
            win_df = df[(df.user == r.user) & (df.ts >= end - u.W) & (df.ts < end)]
            s = win_df[win_df.pair_new]
            if s.empty:
                s = win_df
            ev = [
                f'{x.kind} {x.obj}: pair_new={bool(x.pair_new)}, other_users_before={int(x.popularity)}, '
                f'request_id={x.rid}, PDP verdict={x.verdict}'
                for x in s.itertuples()
            ]
            why = f'pure-ML ({level} tier, score={r.score:.3f}, new_pairs={int(r.new_user_object_pair_count)}, new_obj_pop={int(r.new_obj_popularity)})'
            a = dict(
                severity=level,
                attack_type='bola',
                entity=r.user,
                window_start=float(end - u.W),
                window_end=float(end),
                summary=f'Possible BOLA by {r.user}: {why}',
                model_id=self.model_id,
                score_id=f'{r.user}:{r.win}',
                evidence=ev[:20],
            )
            with open(self.path, 'a') as f:
                f.write(json.dumps(a) + '\n')
            stamp = time.strftime('%d/%m %H:%M', time.gmtime(end))
            print(f'{stamp}Z  {level.upper():6s} {r.user:12s} score={r.score:.3f}  {why}', flush=True)
            if self.analyzer:
                try:
                    req = urllib.request.Request(
                        self.analyzer.rstrip('/') + '/alerts',
                        json.dumps(a).encode(),
                        {'Content-Type': 'application/json'},
                    )
                    urllib.request.urlopen(req, timeout=10).read()
                except OSError as e:
                    print('  incident-analyzer not reached:', e, flush=True)


def live(a, bundle, out, model_id):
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
    alerter = PureMLAlerter(out, model_id, a.analyzer)
    print(f'pure-ML shadow mode ({model_id}): warmup={a.warmup}m, alert-only (never blocks)', flush=True)
    while True:
        if a.stop_file and Path(a.stop_file).exists():
            print(time.strftime('%H:%M:%S'), 'STOP file detected; exiting shadow mode cleanly.', flush=True)
            return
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
                    read_to = until
                else:
                    print(time.strftime('%H:%M:%S'), 'export failed, will retry:', why[:200], flush=True)
                    if a.once:
                        return
                    time.sleep(a.retry)
                    continue
            end = int(read_to // u.STEP) * u.STEP
            if end > scored_to:
                t0 = time.time()
                wd, df = score_pure_ml(obj, http, bundle, max(scored_to, start + a.warmup * 60), end)
                if len(wd):
                    alerter.handle(wd, df)
                    print(time.strftime('%H:%M:%S'), f'{len(wd)} windows scored in {time.time() - t0:.1f} s', flush=True)
                scored_to = end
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
    p.add_argument('mode', choices=['live'])
    p.add_argument('--model', default=str(ROOT/'train/pure_ml/models/RandomForest_18f_hard_neg.joblib'))
    p.add_argument('--out', help='output directory')
    p.add_argument('--analyzer', help='incident-analyzer base URL')
    p.add_argument('--loki', default='http://localhost:13100')
    p.add_argument('--warmup', type=int, default=60)
    p.add_argument('--backfill', type=int, default=30)
    p.add_argument('--lag', type=int, default=30)
    p.add_argument('--retry', type=int, default=30)
    p.add_argument('--stop-file', help='exit cleanly once this file exists')
    p.add_argument('--once', action='store_true')
    a = p.parse_args()
    out = Path(a.out or ROOT/f'results/shadow/pure-ml-{time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())}')
    bundle = joblib.load(a.model)
    assert 'budgets' in bundle and 1.0 in bundle['budgets'] and 5.0 in bundle['budgets'], 'expected train/pure_ml.py bundle'
    model_id = Path(a.model).stem
    live(a, bundle, out, model_id)
    print('alerts ->', out/'alerts.jsonl')
