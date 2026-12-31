import pandas as pd, glob, os
D=os.path.dirname(os.path.abspath(__file__)); R=pd.concat([pd.read_csv(f) for f in sorted(glob.glob(D+'/res-*.csv'))])
print(R.groupby(['dev','model']).seed.nunique().to_string())
def f(x): return f"{int(x.caught.min())}-{int(x.caught.max())} ({x.caught.median():.0f}) @ {x.fa.min():.1f}-{x.fa.max():.1f} ({x.fa.median():.1f})"
A=R[~R['mode'].str.contains('hidden')]
print(A[A.model=='-'][['scen','mode','caught','units','fa']].to_string())
A=A[A.model!='-']
for (dev,b),g in A.groupby(['dev','budget']):
    print(f'\n== dev={dev} budget<={b:.0f}/day: caught min-max (median) @ false alerts/day'); t=g.groupby(['model','mode','scen'])[['caught','fa']].apply(f).unstack()
    print(t[['base','mechanic','share','repeat']].to_string())
B=R[R['mode'].str.contains('hidden')]
print('\n== authorization rule (with grants), ML plain budget 5'); t=B.groupby(['model','mode','scen'])[['caught','fa']].apply(f).unstack(); print(t[['base','mechanic','share','repeat']].to_string())
