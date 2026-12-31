"""Score exported pieces with the two FROZEN models: the thesis model train/final-xgb-20261223 (primary) and the H7 model train/h7 'main' (reference). Same window/feature code as training, no refit, no new threshold.
usage: ml_score.py <out dir> <campaign dir with gaps/> [--units plan.json] [--from epoch] [--to epoch] [--check-h7]"""
import argparse, hashlib, json, os, sys, tempfile
from pathlib import Path
os.environ.setdefault('OMP_NUM_THREADS', '2'); sys.dont_write_bytecode = True
R = Path(__file__).resolve().parents[2]; sys.path[:0] = [str(R/'ml'), str(R/'tests'), str(R/'train')]
import joblib, numpy as np, pandas as pd, uop_v8 as u, h5_v1 as h, shadow as sh
a = argparse.ArgumentParser(); a.add_argument('out'); a.add_argument('campaign'); a.add_argument('--units'); a.add_argument('--from', dest='t0', type=float, default=0); a.add_argument('--to', dest='t1', type=float, default=9e18); a.add_argument('--check-h7', action='store_true'); a = a.parse_args()
O = Path(a.out); O.mkdir(parents=True, exist_ok=True); MODELS = {}
for name, d in (('final-xgb', 'train/final-xgb-20261223'), ('h7', 'train/h7')):
    fz = json.loads((R/d/'FROZEN.sha256').read_text()); assert fz[d+'/model.joblib'] == hashlib.sha256((R/d/'model.joblib').read_bytes()).hexdigest(), name + ' differs from the frozen one'
    b = joblib.load(R/d/'model.joblib'); MODELS[name] = b['main'] if 'main' in b else b
u.OUT = Path(tempfile.mkdtemp(prefix='ev-ml-', dir='/dev/shm'))
obj, http = pd.DataFrame(columns=sh.OBJ_COLS), pd.DataFrame(columns=sh.HTTP_COLS)
for n, d in enumerate(sorted(p.parent for p in Path(a.campaign).rglob('opa.jsonl.gz'))):
    o, hh = u.extract_source(f'{n:04d}', d); obj, http = sh.merge(obj, o, 'rid'), sh.merge(http, hh, 'req_id')
df = sh.history_columns(obj); wd = h.add_popularity(df, u.uop_windows(df)); fa = u.a_features(http, wd); wd = wd.merge(fa, on=['user','win'], how='left'); wd[u.A] = wd[u.A].fillna(0.0)
W0 = wd.sort_values(["user","win"]).reset_index(drop=True)
units = json.load(open(a.units))["units"] if a.units else []
def one(name, B):
    wd = W0.copy()
    wd['score'] = B['model'].predict_proba(wd[B['features']].values.astype(float))[:, 1]
    wd = wd.sort_values(['user','win']).reset_index(drop=True); f = (wd.score > B['thr']).values; prev = np.r_[False, f[:-1]] & (wd.user == wd.user.shift()).values & (wd.win.diff() == 1).values
    wd['flag'] = f & prev if B['k'] == 2 else f; wd['end'] = wd.win * u.STEP; wd = wd[(wd.end - u.W >= a.t0) & (wd.end <= a.t1)].reset_index(drop=True)
    wd['unit'] = None
    for x in units: m = (wd.user == x['actor']) & (wd.end > x['start']) & (wd.end - u.W < x['end']); wd.loc[m, 'unit'] = x['unit_id']
    def alerts(g):
        last, out = {}, []
        for r in g.sort_values('end').itertuples():
            if r.end - last.get(r.user, -1e9) >= u.COOLDOWN: last[r.user] = r.end; out.append((r.end, r.user, round(r.score, 4)))
        return out
    ben = wd[wd.unit.isna()]; fa_ = alerts(ben[ben.flag]); t = np.sort(wd.end.unique()); days = (u.W + np.minimum(np.diff(t), 300).sum())/86400 if len(t) else 0
    U = [dict(unit=x['unit_id'], kind=x['variant_group'], actor=x['actor'], start=x['start'], end=x['end'], windows=int((wd.unit == x['unit_id']).sum()), max_score=float(wd[wd.unit == x['unit_id']].score.max()) if (wd.unit == x['unit_id']).any() else None,
              detected=bool(wd[wd.unit == x['unit_id']].flag.any()), first_flag_end=float(wd[(wd.unit == x['unit_id']) & wd.flag].end.min()) if wd[wd.unit == x['unit_id']].flag.any() else None) for x in units if x['start'] >= a.t0 and x['end'] <= a.t1]
    res = dict(model=name, thr=B['thr'], k=B['k'], features=len(B['features']), hours=round(days*24, 2), windows=len(wd), benign_windows=len(ben), benign_windows_flagged=int(ben.flag.sum()), false_alerts=len(fa_), false_alerts_per_day=round(len(fa_)/days, 2) if days else None, units=len(U), units_detected=sum(x['detected'] for x in U), per_unit=U, alerts=fa_)
    (O/f'ml-{name}.json').write_text(json.dumps(res, indent=1, default=str)); wd[['user','win','end','score','flag','unit'] + B['features']].to_csv(O/f'windows-{name}.csv.gz', index=False)
    print(json.dumps({k: v for k, v in res.items() if k not in ('per_unit','alerts')}, indent=1)); print(pd.DataFrame(U).groupby('kind').detected.agg(['sum','count']) if U else '')
for k_, v_ in MODELS.items(): one(k_, v_)
import shutil; shutil.rmtree(u.OUT)
