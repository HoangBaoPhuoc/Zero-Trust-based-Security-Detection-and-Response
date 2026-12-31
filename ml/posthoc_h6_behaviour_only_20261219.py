# EXPLORATORY 19/12/2026: behaviour-only features (no response size, no response time). Run from repo root.
import sys, warnings, contextlib, io; warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
sys.path[:0]=['train','ml']
from pathlib import Path
import numpy as np, pandas as pd
import h6, train as T
S=Path(sys.argv[1]); C=Path('results/campaign-h6-20261216T1506Z').resolve(); s=h6.plan_start(C); T.Part=h6.Part
with contextlib.redirect_stdout(io.StringIO()): d,f=h6.make_load(C,'H6',s,s+4*3600,s+12*3600,s+14*3600,S/'build',True)()
F=[c for c in f if c not in ('resp_bytes_sum','A_bytes_sum','A_bytes_max','A_rt_p95')]
tr=d[d.split=='train']; va=T.Part(d[d.split=='val']); te=T.Part(d[d.split=='test'])
gap=lambda x:((x.new_user_object_pair_count>0)&~(x.new_obj_popularity>=1)).values
p=tr[gap(tr)]; X,Y=p[F].values.astype(float),p.y.values; vg=gap(va.d); tg=gap(te.d)
print('gap train',len(Y),'attack',int(Y.sum()),'| test gap attack windows',int((tg&(te.d.y==1)).sum()),'benign',int((tg&(te.d.y==0)).sum()))
for name in ('XGBoost','RandomForest','LogReg'):
    make,settings,_,_=T.MODELS[name]
    for seed in range(5):
        T.SEED=seed; best=None
        for prm in settings:
            m=make(dict(prm),(Y==0).sum()/Y.sum()).fit(X,Y); sv=T.scores(m,va.d[F].values.astype(float)); ap=T.average_precision_score(va.d.y[vg],sv[vg])
            for q in (.5,.8,.9,.95,.99,.999):
                thr=float(np.quantile(sv[vg&(va.d.y.values==0)],q))
                for k in (1,2):
                    r=va.judge(va.apply((sv>thr)&vg,k,'rule+specialist')); key=(r['alerts_day']<=5,r['caught'],round(r['f1'],4),-r['alerts_day'],ap)
                    if best is None or key>best[0]: best=(key,m,thr,k)
        key,m,thr,k=best
        st=T.scores(m,te.d[F].values.astype(float)); r=te.judge(te.apply((st>thr)&tg,k,'rule+specialist'))
        print('SEED',name,seed,r['caught'],r['units'],round(r['alerts_day'],2),flush=True)
        if seed==0:
            A=te.d[tg&(te.d.y==1)][F]; B=te.d[tg&(te.d.y==0)][F]; rng=np.random.default_rng(0)
            base=(T.scores(m,A.values.astype(float))>thr).mean(); o={}
            for c in F:
                Z=A.copy(); Z[c]=rng.choice(B[c].values,len(Z)); o[c]=base-(T.scores(m,Z.values.astype(float))>thr).mean()
            print('RELY',name,'base',round(base,3),pd.Series(o).sort_values(ascending=False).head(5).round(3).to_dict())
make,settings,_,_=T.MODELS['XGBoost']; X,Y=tr[F].values.astype(float),tr.y.values; w=(Y==0).sum()/Y.sum()
for seed in range(5):
    T.SEED=seed; best={}
    for prm in settings:
        m=make(dict(prm),w).fit(X,Y); sv=T.scores(m,va.d[F].values.astype(float)); ap=T.average_precision_score(va.d.y,sv)
        for q in (.99,.995,.999,.9995,.9999):
            thr=float(np.quantile(sv[va.d.y==0],q))
            for k in (1,2):
                for mode in ('ML alone','rule+ML'):
                    r=va.judge(va.apply(sv>thr,k,mode)); key=(r['alerts_day']<=5,r['caught'],round(r['f1'],4),-r['alerts_day'],ap)
                    if mode not in best or key>best[mode][0]: best[mode]=(key,m,thr,k)
    for mode,(key,m,thr,k) in best.items():
        r=te.judge(te.apply(T.scores(m,te.d[F].values.astype(float))>thr,k,mode))
        print('SEED',mode.replace(' ','_'),seed,r['caught'],r['units'],round(r['alerts_day'],2),flush=True)
