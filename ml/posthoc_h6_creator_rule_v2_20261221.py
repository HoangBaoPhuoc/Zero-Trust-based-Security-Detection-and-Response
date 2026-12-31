# EXPLORATORY 21/12/2026, post-hoc. v2 adds an ambiguity guard: a POST with a POST by another user within W seconds -> creator UNKNOWN. No OPA verdict used. Owner of a report = the user whose POST created it (inferred from sequential ids);
# rule: reader != creator -> ALERT, reader == creator -> ALLOW, creator unknown (vehicles, no anchor) -> UNKNOWN -> ML. Run from repo root.
import sys, warnings, contextlib, io, bisect, collections; warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
from pathlib import Path
import numpy as np, pandas as pd
R=Path.cwd(); sys.path[:0]=[str(R/'train'),str(R/'ml')]
import h6, train as T, authz_rule as Z, uop_v8 as u
S=Path(sys.argv[1]); C=R/'results/campaign-h6-20261216T1506Z'; s=h6.plan_start(C); T.Part=h6.Part
load=h6.make_load(C,'H6',s,s+4*3600,s+12*3600,s+14*3600,S/'build',True)
with contextlib.redirect_stdout(io.StringIO()): d,f=load()
tr=d[d.split=='train']; va=T.Part(d[d.split=='val']); te=T.Part(d[d.split=='test'])
obj,http=u.load_all(None); obj=obj[obj.user.notna()].copy(); obj['key']=obj.kind+':'+obj.obj.astype(str)
post=http[(http.method=='POST')&http.path.fillna('').str.contains('contact_mechanic|/merchant/contact',regex=True)&http.code.astype(str).str.startswith('2')].sort_values('ts')
pt,pu=post.ts.values,post.user.values
W_AMB=5.0; amb=np.zeros(len(pt),bool)
for k in range(len(pt)-1):
    if pu[k]!=pu[k+1] and pt[k+1]-pt[k]<W_AMB: amb[k]=amb[k+1]=True
print('ambiguous POSTs',int(amb.sum()),'of',len(pt))
rep=obj[obj.kind=='report'].sort_values('ts').copy(); rep['id']=rep.obj.astype(int)
offs=collections.Counter(); seen=set(); cre={}
for r in rep.itertuples():
    first=(r.user,r.id) not in seen; seen.add((r.user,r.id)); n=bisect.bisect_left(pt,r.ts)
    if first and n:   # causal anchor: first read of an id by the user within 20 s after that user's own POST
        k=next((i for i in range(n-1,-1,-1) if pu[i]==r.user and r.ts-pt[i]<20),None)
        if k is not None: offs[r.id-k]+=1
    if offs:
        i=r.id-offs.most_common(1)[0][0]; cre[r.Index]=pu[i] if (0<=i<n and not amb[i]) else None
    else: cre[r.Index]=None
rep['creator']=pd.Series(cre)
j=rep[rep.verdict.isin(['owner','foreign'])&rep.creator.notna()]
print('creator known for',int(rep.creator.notna().sum()),'of',len(rep),'report reads; agreement with OPA verdict',round(float(((j.creator==j.user)==(j.verdict=='owner')).mean()),4),'on',len(j),'| offsets',dict(offs.most_common(3)))
obj['creator']=rep.creator.reindex(obj.index)
def dec(r): 
    if r.kind!='report' or pd.isna(r.creator): return Z.UNKNOWN
    return Z.ALLOW if r.creator==r.user else Z.ALERT
obj['dec']=[dec(r) for r in obj.itertuples()]
print(obj[obj.ts>=s+14*3600].groupby(['kind','dec']).size().to_dict())
by={x:(g.ts.values,g.dec.values) for x,g in obj.sort_values('ts').groupby('user')}
W=[]
for r in te.d.itertuples():
    ts,dv=by[r.user]; i,j2=np.searchsorted(ts,[r.t0,r.t0+300]); W.append(Z.window(dv[i:j2]))
alert=np.array([x==Z.ALERT for x in W]); unk=np.array([x==Z.UNKNOWN for x in W]); y=te.d.y.values==1
print('test windows: alert',int(alert.sum()),'unknown',int(unk.sum()),'allow',int((~alert&~unk).sum()),'| attack windows alert',int((alert&y).sum()),'unknown',int((unk&y).sum()),'allow(skipped)',int((~alert&~unk&y).sum()))
r=te.judge(alert); print('RULE_ONLY',r['caught'],r['units'],round(r['alerts_day'],2),flush=True)
F=[c for c in f if c not in ('resp_bytes_sum','A_bytes_sum','A_bytes_max','A_rt_p95')]
make,settings,_,_=T.MODELS['XGBoost']; Y=tr.y.values; w=(Y==0).sum()/Y.sum()
for seed in range(5):
    T.SEED=seed; best=None
    for p in settings:
        m=make(dict(p),w).fit(tr[F].values.astype(float),Y); sv=T.scores(m,va.d[F].values.astype(float))
        for q in (.99,.995,.999,.9995,.9999):
            thr=float(np.quantile(sv[va.d.y==0],q))
            for k in (1,2):
                rr=va.judge(va.apply(sv>thr,k,'ML alone')); key=(rr['alerts_day']<=5,rr['caught'],round(rr['f1'],4),-rr['alerts_day'])
                if best is None or key>best[0]: best=(key,m,thr,k)
    key,m,thr,k=best; fl=te.apply(T.scores(m,te.d[F].values.astype(float))>thr,k,'ML alone')
    r1=te.judge(alert|(unk&fl)); r2=te.judge(fl)
    print('RES',seed,'creator-rule+ML',r1['caught'],r1['units'],round(r1['alerts_day'],2),'| ML_alone',r2['caught'],round(r2['alerts_day'],2),flush=True)
