# EXPLORATORY 21/12/2026, post-hoc. Authorization rule (ml/authz_rule.py: owner/grant/foreign/unknown); ML only on UNKNOWN windows; history rule dropped. Run from repo root: ml-venv python <file> <cache dir>
import sys, warnings, contextlib, io; warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
from pathlib import Path
import numpy as np, pandas as pd, joblib
R=Path.cwd(); sys.path[:0]=[str(R/'train'),str(R/'ml')]
import h6, train as T, authz_rule as Z
S=Path(sys.argv[1]); C=R/'results/campaign-h6-20261216T1506Z'; s=h6.plan_start(C)
T.Part=h6.Part
load=h6.make_load(C,'H6',s,s+4*3600,s+12*3600,s+14*3600,S/'build',True)
with contextlib.redirect_stdout(io.StringIO()): d,f=load()
tr=d[d.split=='train']; va=T.Part(d[d.split=='val']); te=T.Part(d[d.split=='test'])
import uop_v8 as u
obj,_=u.load_all(None); obj=obj[obj.user.notna()&(obj.ts>=s+14*3600-600)]
obj['key']=obj.kind+':'+obj.obj.astype(str)
print(obj.verdict.value_counts(dropna=False).to_dict())
by={x:(g.ts.values,g.key.values,g.verdict.values) for x,g in obj.sort_values('ts').groupby('user')}
W=[]
for r in te.d.itertuples():
    ts,k,v=by[r.user]; i,j=np.searchsorted(ts,[r.t0,r.t0+300]); W.append((k[i:j],v[i:j]))
print('windows without object rows',sum(len(k)==0 for k,v in W),'of',len(W))
keys=np.unique(obj.key.values)
drop=['resp_bytes_sum','A_bytes_sum','A_bytes_max']; F=[c for c in f if c not in drop]
make,settings,_,_=T.MODELS['XGBoost']; Y=tr.y.values; w=(Y==0).sum()/Y.sum()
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
    fb={mode:te.apply(T.scores(m,te.d[F].values.astype(float))>thr,k,mode) for mode,(key,m,thr,k) in best.items()}
    fb['rule only']=te.rule
    for miss in (0,.1,.25,.5,1):
        hid=set(np.random.default_rng(seed).choice(keys,int(miss*len(keys)),replace=False))
        dec=[Z.window([Z.decide(r.user,y,None if y in hid else x) for y,x in zip(*W[i])]) for i,r in enumerate(te.d.itertuples())]
        alert=np.array([x==Z.ALERT for x in dec]); unk=np.array([x==Z.UNKNOWN for x in dec])
        if seed==0: print('WIN',miss,'alert',int(alert.sum()),'unknown',int(unk.sum()),'allow',len(dec)-int(alert.sum())-int(unk.sum()),'attack windows in allow',int(((~alert)&(~unk)&(te.d.y==1)).sum()),flush=True)
        for name,flag in fb.items():
            r=te.judge(alert|(unk&flag)) if name!='rule only' else te.judge(flag)
            print('RES',miss,seed,name.replace(' ','_'),r['caught'],r['units'],round(r['alerts_day'],2),flush=True)
