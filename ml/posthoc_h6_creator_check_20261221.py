# EXPLORATORY 21/12/2026: independent sanity checks of the creator-from-POST-order inference on H6. Run from repo root.
import sys, warnings, contextlib, io, bisect, collections; warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
from pathlib import Path
import numpy as np, pandas as pd
R=Path.cwd(); sys.path[:0]=[str(R/'train'),str(R/'ml')]
import h6, train as T, uop_v8 as u
S=Path(sys.argv[1]); C=R/'results/campaign-h6-20261216T1506Z'; s=h6.plan_start(C); T.Part=h6.Part
with contextlib.redirect_stdout(io.StringIO()): h6.make_load(C,'H6',s,s+4*3600,s+12*3600,s+14*3600,S/'build',True)()
obj,http=u.load_all(None); obj=obj[obj.user.notna()]
post=http[(http.method=='POST')&http.path.fillna('').str.contains('contact_mechanic|/merchant/contact',regex=True)].sort_values('ts')
print('POST by status:',post.code.astype(str).str[:1].value_counts().to_dict(),'| distinct POST paths',post.path.str.replace(r'\d+','N',regex=True).nunique())
ok=post[post.code.astype(str).str.startswith('2')]; pt,pu=ok.ts.values,ok.user.values
rep=obj[obj.kind=='report'].copy(); rep['id']=rep.obj.astype(int); ids=np.sort(rep.id.unique())
print('2xx POSTs',len(ok),'| distinct report ids read',len(ids),'| id range',ids.min(),ids.max(),'span',ids.max()-ids.min()+1)
off=1218; first=rep.sort_values('ts').groupby('id').agg(ts=('ts','min'),user=('user','first')).reset_index()
first['i']=first.id-off; v=first[(first.i>=0)&(first.i<len(pt))]
print('ids mapping into POST list',len(v),'of',len(first))
print('causality: first read BEFORE its inferred POST ->',int((v.ts.values<pt[v.i.values]).sum()),'of',len(v))
dt=v.ts.values-pt[v.i.values]; print('first read minus POST, seconds: min',round(dt.min(),1),'median',round(float(np.median(dt)),1),'p90',round(float(np.percentile(dt,90)),1))
# neighbouring POSTs from DIFFERENT users within 2 s of each other = ordering risk
gaps=np.diff(pt); close=(gaps<2)&(pu[1:]!=pu[:-1]); print('POST pairs by different users <2 s apart (id order could swap):',int(close.sum()),'of',len(gaps))
# does an alternative offset (+-1) explain reads equally well? -> check how many first-readers==POST user at off-1, off, off+1
for o in (off-1,off,off+1):
    i=first.id-o; m=(i>=0)&(i<len(pt)); print('offset',o,'reader==POST user for first reads:',int((first.user.values[m]==pu[i[m].values]).sum()),'of',int(m.sum()))
