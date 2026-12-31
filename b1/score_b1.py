"""Score one exported period with the FROZEN thesis model train/final-xgb-20261223: no refit, no new threshold.
  score_b1.py <out dir> <export dir> [<export dir> ...] --units plan.json --from <epoch> --to <epoch>
Export dirs before --from only give history (who opened what). Three ways on the same windows:
  1 ownership check alone | 2 ML alone | 3 ownership check, ML only where the owner is unknown
Window, feature, two-in-a-row and cooldown code is the same as eval-results/scripts/ml_score.py."""
import argparse, hashlib, json, os, shutil, sys, tempfile
from pathlib import Path
os.environ.setdefault('OMP_NUM_THREADS', '2'); sys.dont_write_bytecode = True
R = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(R/'ml'), str(R/'tests'), str(R/'train')]
import joblib, numpy as np, pandas as pd, uop_v8 as u, h5_v1 as h, shadow as sh, authz_rule as Z
STAFF = {'merchant01'}

def wilson(k, n):
    if not n: return None
    c, d = (k/n + 1.9208/n)/(1 + 3.8416/n), 1.96*(k/n*(1-k/n)/n + .9604/n**2)**.5/(1 + 3.8416/n); return [round(100*(c-d), 1), round(100*(c+d), 1)]

def load(dirs):
    u.OUT = Path(tempfile.mkdtemp(prefix='b1-', dir='/dev/shm')); obj, http = pd.DataFrame(columns=sh.OBJ_COLS), pd.DataFrame(columns=sh.HTTP_COLS)
    try:
        for n, d in enumerate(sorted({p.parent for x in dirs for p in Path(x).rglob('opa.jsonl.gz')}, key=lambda p: p.name)):
            o, k = u.extract_source(f'{n:04d}', d); obj, http = sh.merge(obj, o, 'rid'), sh.merge(http, k, 'req_id')
    finally: shutil.rmtree(u.OUT)
    return obj, http

def main():
    p = argparse.ArgumentParser(); p.add_argument('out', type=Path); p.add_argument('export', nargs='+'); p.add_argument('--units', type=Path, required=True)
    p.add_argument('--from', dest='t0', type=float, required=True); p.add_argument('--to', dest='t1', type=float, required=True); a = p.parse_args()
    d = R/'train/final-xgb-20261223'; sha = hashlib.sha256((d/'model.joblib').read_bytes()).hexdigest()
    assert json.loads((d/'FROZEN.sha256').read_text())['train/final-xgb-20261223/model.joblib'] == sha, 'model differs from the frozen one'
    B = joblib.load(d/'model.joblib'); units = json.loads(a.units.read_text())['units']; obj, http = load(a.export)
    wd = h.add_popularity(df := sh.history_columns(obj), u.uop_windows(df)); wd = wd.merge(u.a_features(http, wd), on=['user', 'win'], how='left'); wd[u.A] = wd[u.A].fillna(0.0)
    wd = wd.sort_values(['user', 'win']).reset_index(drop=True); wd['score'] = B['model'].predict_proba(wd[B['features']].values.astype(float))[:, 1]
    f = (wd.score > B['thr']).values; prev = np.r_[False, f[:-1]] & (wd.user == wd.user.shift()).values & (wd.win.diff() == 1).values
    wd['ml'] = f & prev if B['k'] == 2 else f; wd['end'] = wd.win*u.STEP; wd['t0'] = wd.end - u.W
    o = obj[obj.user.notna()].sort_values('ts'); no_user = float(obj[(obj.ts >= a.t0) & (obj.ts <= a.t1)].user.isna().mean())
    o = o.assign(dec=[Z.ALLOW if r.user in STAFF and r.kind == 'report' else Z.decide(r.user, r.obj, r.verdict) for r in o.itertuples()])
    by = {k: (g.ts.values, g.dec.values) for k, g in o.groupby('user')}; wd = wd[(wd.t0 >= a.t0) & (wd.end <= a.t1)].reset_index(drop=True); dec = []
    for r in wd.itertuples(): ts, v = by.get(r.user, (np.array([]), [])); i, j = np.searchsorted(ts, [r.t0, r.end]); dec.append(Z.window(v[i:j]))
    wd['authz'] = dec; wd['unit'] = None; units = [x for x in units if x['start'] >= a.t0 and x['end'] <= a.t1]
    tf = a.units.with_name('plan.targets.json'); T = json.loads(tf.read_text()) if tf.exists() else {}; info = {}
    for x in units:
        wd.loc[(wd.user == x['actor']) & (wd.end > x['start']) & (wd.t0 < x['end']), 'unit'] = x['unit_id']
        r = o[(o.user == x['actor']) & (o.ts >= x['start']) & (o.ts < x['end'])]; r = r[r.obj.astype(str).isin(set(T[x['unit_id']].values()))] if x['unit_id'] in T else r[r.verdict != 'owner']
        opened = [bool(((o.obj == b) & (o.user != x['actor']) & (o.ts < r.ts.min())).any()) for b in r.obj.unique()]
        info[x['unit_id']] = dict(reads=len(r), verdicts=r.verdict.value_counts().to_dict(), all_unknown=bool(len(r)) and bool((r.dec == Z.UNKNOWN).all()), any_opened_before=any(opened))
    al, un, ml = (wd.authz == Z.ALERT).values, (wd.authz == Z.UNKNOWN).values, wd.ml.values; ben = wd.unit.isna().values
    t = np.sort(wd.end.unique()); days = (u.W + np.minimum(np.diff(t), 300).sum())/86400; rows, per = {}, {x['unit_id']: dict(kind=x['variant_group'].split(':')[1], actor=x['actor'], **info[x['unit_id']]) for x in units}
    valid = [k for k, x in per.items() if x['all_unknown']] if T else list(per)
    for name, fl in (('ownership_check', al), ('ml_alone', ml), ('ownership_check_then_ml', al | (un & ml))):
        last, fa = {}, 0
        for r in wd[ben & fl].sort_values('end').itertuples():
            if r.end - last.get(r.user, -1e9) >= u.COOLDOWN: last[r.user] = r.end; fa += 1
        hit = set(wd.unit[fl & ~ben]);  kinds = {}
        for k in valid: q = kinds.setdefault(per[k]['kind'], [0, 0]); q[0] += k in hit; q[1] += 1
        for k in per: per[k][name] = k in hit
        n = sum(k in hit for k in valid); rows[name] = dict(caught=n, units=len(valid), ci95=wilson(n, len(valid)), by_kind=kinds, false_alerts=fa, false_alerts_per_day=round(fa/days, 2))
    s = {g: [sum(per[k]['ml_alone'] for k in valid if per[k]['any_opened_before'] == g), sum(per[k]['any_opened_before'] == g for k in valid)] for g in (True, False)}
    res = dict(model_sha256=sha, thr=B['thr'], k=B['k'], hours=round(days*24, 2), reads_without_user=round(no_user, 4), units_planned=len(units), units_valid=len(valid), invalid=[k for k in per if k not in valid],
               benign_windows=int(ben.sum()), benign_windows_unknown=int((ben & un).sum()), ways=rows, ml_when_opened_before=s[True], ml_when_never_opened=s[False], per_unit=per)
    a.out.mkdir(parents=True, exist_ok=False); (a.out/'result.json').write_text(json.dumps(res, indent=1, default=str)); wd.to_csv(a.out/'windows.csv.gz', index=False)
    print(json.dumps({k: v for k, v in res.items() if k != 'per_unit'}, indent=1, default=str))
if __name__ == '__main__': main()
