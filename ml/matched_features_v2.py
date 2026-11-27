#!/usr/bin/env python3
"""Versioned matched-pilot features and exact request-ledger labels.

Overrides are process-local and restored; original frozen modules stay unchanged.
Ownership, pair IDs, labels and request IDs are never model features.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from unittest.mock import patch

import ab_features as ab
import features_v2 as fv

_ORIGINAL_OBJECT_IDS = fv.object_ids


def object_ids(path):
    ids=_ORIGINAL_OBJECT_IDS(path)
    # Public objects remain objects. Namespace by resource type just as numeric IDs are.
    from urllib.parse import urlsplit
    ids |= {f'{resource}:{value}' for resource,value in fv._OPAQUE_SEG_RE.findall(urlsplit(path or '').path)}
    return ids


def resolve_request_ids(raw, rows):
    """Bridge proxy-rewritten request IDs using a uniform, label-independent correlation UUID."""
    mapping=defaultdict(set)
    path=fv.gate._stream_path(str(raw),'opa')
    if not path:raise ValueError('Missing raw OPA stream')
    with fv.gate._open_any(path) as f:
        for line in f:
            body=fv.gate._body(json.loads(line))
            headers=fv._opa_http(body).get('headers') or {}
            cid,rid=headers.get('x-correlation-id'),headers.get('x-request-id')
            if cid and rid:mapping[cid].add(rid)
    output=[]
    for row in rows:
        cid=row['request_id'];ids=mapping.get(cid,set())
        if len(ids)>1:raise ValueError('Ambiguous correlation UUID maps to different transport IDs')
        output.append(dict(row,client_correlation_id=cid,request_id=next(iter(ids)) if ids else cid))
    return output


def verified_records(rows):
    index={}
    for row in rows:
        rid=row['request_id']
        if rid in index:raise ValueError('Duplicate ledger request ID')
        if row.get('phase')=='measurement' and row.get('verified_label') not in ('benign','attack'):
            raise ValueError('Unknown measured outcome cannot become benign')
        index[rid]=row
    return index


def trace_quality(events, rows, minimum=.95):
    by=defaultdict(list)
    for event in events:
        if event.get('req_id'):by[event['req_id']].append(event)
    groups=defaultdict(Counter)
    failures=[]
    for row in rows:
        if row.get('phase')!='measurement':continue
        observed=[e for e in by[row['request_id']] if e['entity']==row['entity']
                  and e.get('method')==row['method'] and e.get('path')==row['path']]
        http=any(e['stream']=='envoy' and str(e.get('code'))==str(row['http_code']) for e in observed)
        opa=any(e['stream']=='opa' and ab.pair(e) is not None and isinstance(e.get('decision'),bool) for e in observed)
        for key in ['arm:'+row['verified_label'],'episode:'+row['episode_id']]:
            groups[key].update(total=1,http=int(http),opa=int(opa),both=int(http and opa))
        if not (http and opa):failures.append(dict(request_id=row['request_id'],http=http,opa=opa))
    summary={k:dict(v,coverage=v['both']/v['total']) for k,v in groups.items()}
    return dict(passed=bool(summary) and all(v['coverage']>=minimum for v in summary.values()),
                groups=summary,missing=failures)


class RequestLabels:
    def __init__(self, rows):
        self.records=verified_records(rows)
        self.reasons=Counter()

    def label(self, entity, start, end, events, unused):
        http=[e for e in events if e['stream']=='envoy']
        rows=[]
        for e in http:
            row=self.records.get(e.get('req_id'))
            if not row or row['entity']!=entity or row.get('path')!=e.get('path') or row.get('method')!=e.get('method'):
                self.reasons['unknown_or_mismatched_http_window']+=1
                return 'attack_idle',None  # exclude; never silently label missing ground truth benign
            if row['phase'] in ('setup','precondition') or row.get('exclude_from_evaluation'):
                self.reasons['setup_or_preconditioning_window']+=1
                return 'attack_idle',None
            if row.get('verified_label') not in ('benign','attack'):
                self.reasons['unknown_outcome_window']+=1
                return 'attack_idle',None
            rows.append(row)
        scored=[r for r in rows if r['phase']=='measurement']
        episodes={r['episode_id'] for r in scored}
        if len(episodes)>1:
            self.reasons['multiple_scored_episodes_in_window']+=1
            return 'attack_idle',None
        if not rows:
            self.reasons['no_http_window']+=1
            return 'attack_idle',None
        selected=next((r for r in scored if r['verified_label']=='attack'),scored[0] if scored else None)
        if selected is None:return 'benign',None
        run=dict(run_id=selected['episode_id'],scenario='bola' if selected['verified_label']=='attack' else '',
                 variant_group=selected['variant_group'])
        return selected['verified_label'],run


def build_dataset(raw, request_ledger, out, minimum=.95):
    if out.exists():raise ValueError('Use new output; do not overwrite pilot features')
    pilot=json.loads((request_ledger.parent/'pilot.json').read_text())
    if pilot.get('quality',{}).get('passed') is not True:
        raise ValueError('Pilot outcome/balance quality must pass before feature extraction')
    rows=[json.loads(line) for line in request_ledger.read_text().splitlines()]
    rows=resolve_request_ids(raw,rows)
    labels=RequestLabels(rows)
    out.mkdir(parents=True)
    (out/'request-id-map.json').write_text(json.dumps({r['client_correlation_id']:r['request_id'] for r in rows},indent=2))
    cache=out/'events';cache.mkdir()
    # The export directory is a single pilot chunk; current extractor preserves original timestamp/user joins.
    with patch.object(fv,'object_ids',object_ids):
        meta=ab.extract_one((raw,cache))
    meta['matched_parser_sha256']=ab.sha256(__file__)
    (cache/(raw.name+'.meta.json')).write_text(json.dumps(meta,indent=2))
    events=list(ab.read_cache(cache/(raw.name+'.jsonl.gz')))
    quality=trace_quality(events,rows,minimum)
    (out/'trace-quality.json').write_text(json.dumps(quality,indent=2))
    if not quality['passed']:raise ValueError('Per-arm/episode Envoy+OPA trace coverage failed')
    starts=[r['start'] for r in rows]
    # Raw export end is supplied by the successful pilot; preserve tail windows after last request.
    ledger=out/'chunks.jsonl'
    ledger.write_text(json.dumps(dict(chunk_id=raw.name,status='valid',t_start=min(starts),t_end=pilot['end']))+'\n')
    with patch.object(fv.gate,'load_runs',lambda unused:[]), \
         patch.object(fv,'RunIndex',lambda unused:labels),patch.object(fv,'label_window',labels.label):
        ab.build(cache,ledger,out/'features','c9999')
    import csv
    observed=Counter()
    for table in (out/'features').glob('*.csv.gz'):
        with fv.gate._open_any(str(table)) as f:
            for row in csv.DictReader(f):
                if row['label'] in ('benign','attack') and row['run_id']:
                    observed[row['run_id']]+=1
    expected={r['episode_id'] for r in rows if r['phase']=='measurement'}
    missing_episodes=sorted(expected-set(observed))
    audit=dict(format='matched-bola-v2',role='pilot_features_not_confirmation',
               label_exclusion_reasons=dict(labels.reasons),trace_quality=quality,
               episode_window_counts=dict(observed),missing_episodes=missing_episodes,
               objects='all recognized resource IDs including opaque public posts',
               label_source='offline request-ID ledger and verified application responses',
               request_ledger_sha256=ab.sha256(request_ledger),parser_sha256=ab.sha256(__file__),
               forbidden_model_inputs=['owner','verified_label','pair_id','episode_id','request_id','phase','QA'])
    (out/'dataset-audit.json').write_text(json.dumps(audit,indent=2))
    if missing_episodes:raise ValueError('Measured episodes have no verified feature windows: '+str(missing_episodes))
    if labels.reasons['multiple_scored_episodes_in_window']:
        raise ValueError('Scored episodes overlap feature windows')
    return audit


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw',required=True,type=Path)
    p.add_argument('--requests',required=True,type=Path)
    p.add_argument('--out',required=True,type=Path)
    args=p.parse_args()
    print(json.dumps(build_dataset(args.raw,args.requests,args.out),indent=2))
