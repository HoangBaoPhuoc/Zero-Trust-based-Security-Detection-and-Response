#!/usr/bin/env python3
"""Complete half-open Loki exports: bounded queries, no silent page/error loss."""
import argparse
from decimal import Decimal
import gzip
import hashlib
import json
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

STREAMS={'envoy':'{job="envoy-access"}','opa':'{job="opa-decisions"}','bff':'{job="bff-audit"}'}


def query(loki,selector,start,end,limit):
    url=loki.rstrip('/')+'/loki/api/v1/query_range?'+urlencode(dict(query=selector,start=start,end=end,limit=limit,direction='forward'))
    with urlopen(url,timeout=30) as response: result=json.load(response)
    if result.get('status')!='success' or result.get('warnings'):
        raise ValueError('Loki query failed or warned; export completeness is unknown')
    if result.get('data',{}).get('resultType')!='streams': raise ValueError('Expected log streams')
    return result['data']['result']


def interval(fetch,start,end,limit):
    streams=fetch(start,end,limit)
    rows=[]
    for stream in streams:
        for ts,line in stream['values']:
            if not start<=int(ts)<end: raise ValueError('Loki returned out-of-range timestamp')
            rows.append(dict(ts_ns=str(ts),labels=stream['stream'],line=line))
    if len(rows)>=limit:
        if end-start<=1: raise ValueError('Saturated single nanosecond; cannot guarantee complete export')
        middle=(start+end)//2
        yield from interval(fetch,start,middle,limit)
        yield from interval(fetch,middle,end,limit)
    else:
        yield from sorted(rows,key=lambda r:(int(r['ts_ns']),json.dumps(r['labels'],sort_keys=True),r['line']))


def export(loki,start,end,out,limit=400,span_seconds=60):
    out=Path(out)
    if out.exists(): raise ValueError('Preserve previous export')
    a=int(Decimal(str(start))*10**9);b=int(Decimal(str(end))*10**9)
    if a>=b or limit<2 or span_seconds<=0: raise ValueError('Invalid export bounds/page size')
    out.mkdir(parents=True,mode=0o700)
    audit=dict(format='verified-loki-export-v1',passed=False,start_ns=a,end_ns=b,streams={})
    try:
        for name,selector in STREAMS.items():
            count=0;calls=0;target=out/(name+'.jsonl.gz');partial=out/(name+'.jsonl.gz.partial')
            def fetch(left,right,page):
                nonlocal calls
                calls+=1
                return query(loki,selector,left,right,page)
            with gzip.open(partial,'wt') as file:
                cur=a
                while cur<b:
                    stop=min(b,cur+int(span_seconds*10**9))
                    for row in interval(fetch,cur,stop,limit):
                        file.write(json.dumps(row)+'\n');count+=1
                    cur=stop
            partial.replace(target)
            audit['streams'][name]=dict(rows=count,queries=calls,sha256=hashlib.sha256(target.read_bytes()).hexdigest())
        if not all(audit['streams'][name]['rows'] for name in ('envoy','opa')):
            raise ValueError('Required HTTP/OPA stream empty')
        audit['passed']=True
    except Exception as error:
        audit['failure_type']=type(error).__name__
        raise
    finally:
        (out/'export-audit.json').write_text(json.dumps(audit,indent=2))
    return audit


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--loki',required=True);p.add_argument('--start',required=True);p.add_argument('--end',required=True)
    p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    print(json.dumps(export(a.loki,a.start,a.end,a.out),indent=2))
