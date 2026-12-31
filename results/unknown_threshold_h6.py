# H6 test, exploratory, real logs only. ML used only on windows with an unknown owner: false alerts/day there vs threshold,
# and as a PROXY for detection the units the ML alone catches at that threshold (those attacks have a KNOWN owner; H6 has none with unknown).
import sys; sys.dont_write_bytecode=True; sys.path[:0]=['train','ml']
import h7,h6,uop_v8 as u,authz_rule as Z,joblib,numpy as np
S=h6.plan_start(h7.H6DIR); out=h7.R/'train/h7-check'; wd,first=h7.windows(h7.H6DIR,'H6',out/'build'); p=h6.Part(wd[first>=S+36000]); y=p.d.y.values==1
b=joblib.load(out/'model.joblib')['main']; s=b['model'].predict_proba(p.d[b['features']].values.astype(float))[:,1]; print('frozen-style thr',round(b['thr'],4),'k',b['k'])
o=u.load_all(None)[0]; o=o[o.user.notna()].sort_values('ts'); o=o.assign(dec=[Z.decide(r.user,r.obj,r.verdict) for r in o.itertuples()])
by={k:(g.ts.values,g.dec.values) for k,g in o.groupby('user')}; w=[]
for r in p.d.itertuples():
    ts,v=by[r.user]; i,j=np.searchsorted(ts,[r.t0,r.t0+300]); w.append(Z.window(v[i:j]))
un=np.array(w)==Z.UNKNOWN; print('days',round(p.days,2),'unknown windows',un.sum(),'attack among them',(un&y).sum(),'users',p.d.user.nunique())
def row(name,f):
    a=p.judge(f&un)['alerts_day']; r=p.judge(f); rep=p.d.kind.values if 'kind' in p.d else None
    print(f"{name:22s} false/day on unknown {a:7.2f} | windows flagged there {(f&un&~y).sum():4d} | ML-alone units {r['caught']}/{r['units']} window recall {r['recall']:.3f} | false/day if used on all {r['alerts_day']:.1f}")
row('alert everything',np.ones(len(y),bool)); row('history rule',p.rule); row('ML current thr+k',p.apply(s>b['thr'],b['k'],'ML alone'))
for t in (.5,.3,.2,.1,.05,.03,.02,.01,.005): row(f'ML thr {t}',s>t)
# threshold chosen on first half of the test period, checked on the second half
t0=p.d.t0.values.astype(float); mid=t0.min()+(t0.max()-t0.min())/2
A,B=t0<mid,t0>=mid; best=None
for t in sorted(set(np.round(np.quantile(s[un&~y&A],np.linspace(.8,.9995,60)),6))):
    q=h6.Part(p.d[A]); 
    if q.judge((s>t)[A]&un[A])['alerts_day']<=5: best=t; break
q=h6.Part(p.d[B]); r=q.judge((s>best)[B]); print('chosen on half 1:',best,'| half 2: false/day on unknown',round(q.judge((s>best)[B]&un[B])['alerts_day'],2),'| ML-alone units',r['caught'],'/',r['units'],'window recall',round(r['recall'],3))
z=p.judge(s>best); nw=(p.d.new_user_object_pair_count>0).values; print('window recall without a new object at that thr',round((s>best)[y&~nw].mean(),3),'with',round((s>best)[y&nw].mean(),3))
