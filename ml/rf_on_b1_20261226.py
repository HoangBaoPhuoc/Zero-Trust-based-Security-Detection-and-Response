# Score the frozen comparison RF once on the B1 windows that b1/score_b1.py already built. First checks that the same code gives back the recorded XGBoost scores.
import json, hashlib, sys; import joblib, numpy as np, pandas as pd
from pathlib import Path
E, O = Path('eval-results/evidence/B1-KHONG-RO-CHU'), Path('results/rf-sosanh-20261226'); assert not (O/'b1.json').exists(), 'already scored'
w = pd.read_csv(E/'windows.csv.gz').sort_values(['user', 'win']).reset_index(drop=True); r = json.loads((E/'result.json').read_text()); days = r['hours']/24; ben, unk = w.unit.isna(), w.authz == 'unknown'
fz = json.loads((O/'model/FROZEN.sha256').read_text()); assert hashlib.sha256((O/'model/model.joblib').read_bytes()).hexdigest() == fz[str(O/'model/model.joblib')]
def flags(B):
    s = B['model'].predict_proba(w[B['features']].values.astype(float))[:, 1]; f = s > B['thr']
    p = np.r_[False, f[:-1]] & (w.user == w.user.shift()).values & (w.win.diff() == 1).values; return s, (f & p if B['k'] == 2 else f)
def ev(f):
    last, by = {}, {}
    for x in w[ben & f].sort_values('end').itertuples():
        if x.end - last.get(x.user, -1e9) >= 900: last[x.user] = x.end; by[x.user] = by.get(x.user, 0) + 1
    hit = set(w.unit[f & ~ben]); k = {}
    for u, v in r['per_unit'].items(): q = k.setdefault(v['kind'], [0, 0]); q[0] += u in hit; q[1] += 1
    return dict(caught=len(hit), units=len(r['per_unit']), by_kind=k, false_alerts=sum(by.values()), per_day=round(sum(by.values())/days, 2), by_user=by)
X, F = joblib.load('train/final-xgb-20261223/model.joblib'), joblib.load(O/'model/model.joblib'); sx, fx = flags(X)
dif = float(np.abs(sx - w.score).max()); print('XGB score difference', dif, '| flag mismatches', int((fx != w.ml).sum()))
# the first window of the scored period can lack its predecessor in the file; anything beyond that means the code differs
assert dif < 1e-6 and ev(fx)['caught'] == r['ways']['ml_alone']['caught'] and ev(fx)['false_alerts'] == r['ways']['ml_alone']['false_alerts']
assert X['features'] == F['features']; _, ff = flags(F)
out = dict(rf_thr=F['thr'], rf_k=F['k'], same_training_windows=fz['training_windows'] == json.loads(Path('train/final-xgb-20261223/FROZEN.sha256').read_text())['training_windows'],
           XGBoost=dict(ml_alone=ev(fx), ownership_then_ml=ev(fx & unk)), RandomForest=dict(ml_alone=ev(ff), ownership_then_ml=ev(ff & unk)))
(O/'b1.json').write_text(json.dumps(out, indent=1)); print(json.dumps(out, indent=1))
