# EXPLORATORY 19/12/2026, post-hoc after H6 was scored. Run from repo root: ml-venv python <this file> <cache dir>
import sys, warnings, contextlib, io; warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
from pathlib import Path
import numpy as np, pandas as pd, joblib
R=Path.cwd(); sys.path[:0]=[str(R/'train'),str(R/'ml')]
import h6, train as T
S=Path(sys.argv[1]); C=R/'results/campaign-h6-20261216T1506Z'; s=h6.plan_start(C)
T.Part=h6.Part
load=h6.make_load(C,'H6',s,s+4*3600,s+12*3600,s+14*3600,S/'build',True)
with contextlib.redirect_stdout(io.StringIO()): d,f=load()
tr=d[d.split=='train']; va=T.Part(d[d.split=='val']); te=T.Part(d[d.split=='test'])
# 1. frozen models reproduced + unit-level overlap
M={n:joblib.load(R/f'train/h6/models/XGBoost-{n}.joblib') for n in ('ML_alone','rule_ML')}
for n,a in M.items():
    flag=te.apply(T.scores(a['model'],te.d[a['features']].values.astype(float))>a['threshold'],a['k'],a['mode'])
    r=te.judge(flag); print(n,r['caught'],round(r['alerts_day'],2))
a=M['ML_alone']; sc=T.scores(a['model'],te.d[a['features']].values.astype(float)); ml=sc>a['threshold']
y=te.d.y.values==1
print('attack windows',y.sum(),'rule fires',(te.rule&y).sum(),'ML also fires on those',(te.rule&ml&y).sum(),'| no new object',(y&~te.new).sum(),'ML fires there',(y&~te.new&ml).sum())
print('benign windows',(~y).sum(),'rule',(te.rule&~y).sum(),'ML',(ml&~y).sum(),'new-object benign',(te.new&~y).sum())
make,settings,_,_=T.MODELS['XGBoost']; Y=tr.y.values; w=(Y==0).sum()/Y.sum()
rulem=None
for label,drop in (('all features',[]),('no resp_bytes_sum',['resp_bytes_sum']),('no size features',['resp_bytes_sum','A_bytes_sum','A_bytes_max'])):
    F=[c for c in f if c not in drop]
    for seed in range(5):
        T.SEED=seed; best={}
        for p in settings:
            m=make(dict(p),w).fit(tr[F].values.astype(float),Y); sv=T.scores(m,va.d[F].values.astype(float)); ap=T.average_precision_score(va.d.y,sv)
            for q in (.99,.995,.999,.9995,.9999):
                thr=float(np.quantile(sv[va.d.y==0],q))
                for k in (1,2):
                    for mode in ('ML alone','rule+ML'):
                        r=va.judge(va.apply(sv>thr,k,mode)); key=(r['alerts_day']<=5,r['caught'],round(r['f1'],4),-r['alerts_day'],ap)
                        if mode not in best or key>best[mode][0]: best[mode]=(key,m,thr,k)
        for mode,(key,m,thr,k) in best.items():
            r=te.judge(te.apply(T.scores(m,te.d[F].values.astype(float))>thr,k,mode))
            print(f"{label:18s} seed{seed} {mode:8s} caught {r['caught']} fa {r['alerts_day']:.1f} k{k}")
