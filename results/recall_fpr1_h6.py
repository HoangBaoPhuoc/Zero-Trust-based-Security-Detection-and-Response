# H6, clean features, exploratory: outline criterion recall at FPR 1% (threshold read off the test benign windows = oracle) and at the development-set 99th percentile.
import sys; sys.dont_write_bytecode=True; sys.path[:0]=['train','ml']
import h7,h6,joblib,numpy as np
from sklearn.metrics import average_precision_score as ap
S=h6.plan_start(h7.H6DIR); o=h7.R/'train/h7-check'; wd,first=h7.windows(h7.H6DIR,'H6',o/'build'); p=h6.Part(wd[first>=S+36000]); y=p.d.y.values==1; B=joblib.load(o/'model.joblib')
for n,b in B.items():
    s=b['model'].predict_proba(p.d[b['features']].values.astype(float))[:,1]
    for q in (.99,.999):
        f=s>np.quantile(s[~y],q); r=p.judge(f); g=p.d[y].assign(f=f[y]).groupby('cls'); per={c.split(':')[1]:f"{int(x.groupby('unit').f.any().sum())}/{x.unit.nunique()}" for c,x in g}
        print(n,f'FPR {1-q:.3f}: window recall {f[y].mean():.3f}, units {r["caught"]}/{r["units"]}, false alerts/day {r["alerts_day"]:.1f}',per)
    print(n,'PR-AUC',round(ap(y,s),3))
dec=p.d; print('attack windows with >=1 new pair:',round((dec[y].new_user_object_pair_count>0).mean(),3)); f=B['main']; s=f['model'].predict_proba(p.d[f['features']].values.astype(float))[:,1]>f['thr']
nw=(p.d.new_user_object_pair_count>0).values; print('window recall | new pair in window:',round(s[y&nw].mean(),3),'| attack window without a new pair:',round(s[y&~nw].mean(),3))
