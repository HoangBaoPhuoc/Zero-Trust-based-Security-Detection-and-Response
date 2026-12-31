# EXPLORATORY 22/12/2026, post-hoc on H6 (test already seen). Question: in rule+ML, does the FALSE-ALERT reduction come
# from the history rule or from the "new object" gate? Behaviour-only features (no size, no response time). Run from repo root:
#   ml-venv/bin/python ml/posthoc_h6_gate_ablation_20261222.py train/h6
import sys, warnings, contextlib, io; warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
sys.path[:0]=['train','ml']
from pathlib import Path
import numpy as np
import h6, train as T
S=Path(sys.argv[1]); C=Path('results/campaign-h6-20261216T1506Z').resolve(); s=h6.plan_start(C); T.Part=h6.Part
with contextlib.redirect_stdout(io.StringIO()): d,f=h6.make_load(C,'H6',s,s+4*3600,s+12*3600,s+14*3600,S/'build',True)()
F=[c for c in f if c not in ('resp_bytes_sum','A_bytes_sum','A_bytes_max','A_rt_p95')]
tr=d[d.split=='train']; va=T.Part(d[d.split=='val']); te=T.Part(d[d.split=='test'])

def combine(P, flag, k, mode):
    flag = P.apply(flag, k, 'ML alone')          # persistence only
    if mode == 'ML alone': return flag
    if mode == 'gate only (new & ML)': return P.new & flag
    if mode == 'rule | ML (no gate)': return P.rule | flag
    return P.rule | (P.new & flag)               # rule+ML, as in train.py

MODES=('ML alone','gate only (new & ML)','rule | ML (no gate)','rule+ML')
for name,P in (('val',va),('test',te)):
    y=P.d.y.values==1
    print(f'{name}: windows {len(y)}, benign windows with new object {int((P.new&~y).sum())}/{int((~y).sum())}; '
          f'rule alone {P.judge(P.rule)["caught"]}/{P.judge(P.rule)["units"]} @ {P.judge(P.rule)["alerts_day"]:.1f}/day; '
          f'any-new {P.judge(P.new)["caught"]} @ {P.judge(P.new)["alerts_day"]:.1f}/day')

make,settings,_,_=T.MODELS['XGBoost']; X,Y=tr[F].values.astype(float),tr.y.values; w=(Y==0).sum()/Y.sum()
for seed in range(5):
    T.SEED=seed; best={}
    for prm in settings:
        m=make(dict(prm),w).fit(X,Y); sv=T.scores(m,va.d[F].values.astype(float))
        for q in (.9,.95,.99,.995,.999,.9995,.9999):
            thr=float(np.quantile(sv[va.d.y==0],q))
            for k in (1,2):
                for mode in MODES:
                    r=va.judge(combine(va,sv>thr,k,mode)); key=(r['alerts_day']<=5,r['caught'],round(r['f1'],4),-r['alerts_day'])
                    if mode not in best or key>best[mode][0]: best[mode]=(key,m,thr,k)
    for mode,(key,m,thr,k) in best.items():
        st=T.scores(m,te.d[F].values.astype(float)); fl=combine(te,st>thr,k,mode); r=te.judge(fl)
        raw=te.apply(st>thr,k,'ML alone'); yb=te.d.y.values==0
        print(f'SEED {seed} {mode:22s} caught {r["caught"]}/{r["units"]} alerts/day {r["alerts_day"]:5.1f} | '
              f'ML benign hits: total {int((raw&yb).sum())}, outside gate {int((raw&yb&~te.new).sum())}, '
              f'on rule windows {int((raw&yb&te.rule).sum())}', flush=True)
