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
import uop_v8 as u
obj,http=u.load_all(None)
lab,*_=u.request_labels()
obj['att']=obj.rid.map(lambda x:lab.get(x,(None,None))[0]=='attack')
print(list(obj.columns)); print(list(http.columns))
col=[c for c in ('bytes','resp_bytes','bytes_sent') if c in obj.columns]
o=obj if col else obj.merge(http[['req_id','bytes','code']].rename(columns={'req_id':'rid'}),on='rid',how='left')
col=col[0] if col else 'bytes'
o=o[o.ts>=s+14*3600]
r=o[o.kind=='report']; print(r.groupby(['att',col]).size().to_string()); print(r.groupby(['att',col]).obj.nunique().to_string()); r2=r.assign(id=r.obj.astype(int)); print(r2.groupby(['att',col]).id.agg(['min','max']).to_string())
