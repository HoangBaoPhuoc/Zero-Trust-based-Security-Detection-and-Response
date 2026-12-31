#!/usr/bin/env python3
"""EXPLORATORY 18/12/2026, post-hoc: infer a report's creator from the order of logged POSTs (sequential ids), H5 and H5b only.
Usage: ml-venv/bin/python ml/posthoc_creator_order_20261218.py <cache dir>   (run from the repo root)"""
import sys,glob,warnings,contextlib,io,collections; warnings.filterwarnings('ignore'); sys.dont_write_bytecode=True
sys.path[:0]=['ml']
from pathlib import Path
import pandas as pd
import h5_v1 as h, uop_v8 as u
S=Path(sys.argv[1])
for tag,pat in (('H5','results/campaign-h5-20261211T0642Z'),('H5b','results/campaign-h5b-20261213T0827Z')):
    C=glob.glob(pat)[0]
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        h.setup(C,S/('credit-'+tag)); obj,http=u.load_all(None); lab,scen,hb,ut=u.request_labels()
    post=http[(http.method=='POST')&http.path.fillna('').str.contains('contact_mechanic|/merchant/contact',regex=True)&http.code.str.startswith('2')]
    rep=obj[(obj.kind=='report')&obj.user.notna()].sort_values('ts').copy(); rep['id']=rep.obj.astype(int)
    P=post.sort_values('ts'); pt=P.ts.values; pu=P.user.values
    # causal: an anchor = a user's first-ever read of an id within 20 s after that same user's POST (create-then-read)
    offs=collections.Counter(); seen=set(); out=[]
    import bisect
    for r in rep.itertuples():
        first=(r.user,r.id) not in seen; seen.add((r.user,r.id))
        n=bisect.bisect_left(pt,r.ts)
        if first and n:
            k=next((i for i in range(n-1,-1,-1) if pu[i]==r.user and r.ts-pt[i]<20),None)
            if k is not None: offs[r.id-k]+=1
        if not offs: out.append((None,first)); continue
        off=offs.most_common(1)[0][0]; i=r.id-off
        out.append((pu[i] if 0<=i<n else None,first))
    rep['creator']=[o[0] for o in out]; rep['first']=[o[1] for o in out]
    rep['att']=rep.rid.map(lambda x:lab.get(x,(None,None))[0]=='attack')
    a=rep[rep.att]; b=rep[~rep.att & rep.rid.map(lambda x:lab.get(x,(None,None))[0]!='context')]
    for name,x in (('legit',b),('attack',a)):
        print(f"  {name:6s} report reads {len(x):6d} | creator=reader {int((x.creator==x.user).sum()):6d} | creator=someone else {int((x.creator.notna()&(x.creator!=x.user)).sum()):5d} | cannot tell {int(x.creator.isna().sum()):5d}")
    j=rep[rep.verdict.isin(['owner','foreign'])&rep.creator.notna()]
    print('  agreement with OPA verdict:', round(float(((j.creator==j.user)==(j.verdict=='owner')).mean()),4),'on',len(j),'reads | offsets seen',dict(offs.most_common(3)))
