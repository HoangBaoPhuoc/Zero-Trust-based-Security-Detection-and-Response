"""Corrected HTTP/OPA feature contract for new collections.

Legacy features_v2 remains frozen for reproducing old model semantics. Units:
A counts canonical HTTP method/path requests; B counts canonical OPA policy hops.
"""
from bisect import bisect_left
from collections import Counter
import json
import math
import re
import statistics
from urllib.parse import parse_qsl, urlsplit

import ab_features as ab
import features_v2 as fv

SCHEMA='http-opa-separated-v2'
A_COLS=list(ab.A_COLS)
B_COLS=list(ab.B_CORE)
_DEDUPLICATE=ab.deduplicate
_OPA_PARSER=fv._make_opa_parser
_UUID=re.compile(r'[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}')
_RESOURCE=re.compile(r'/([a-z_]+)/(\d+|[A-Za-z0-9]{20,})(?=/|$)')
_ID_QUERY=re.compile(r'(^id$|_id$|^vin$)',re.I)


def object_ids(path):
    parts=urlsplit(path or '')
    result={'uuid:'+v.lower() for v in _UUID.findall(parts.path)}
    for resource,value in _RESOURCE.findall(parts.path):
        if value.isdigit() or len(value)>=20:
            result.add(resource+':'+value)
    for key,value in parse_qsl(parts.query,keep_blank_values=False):
        if _ID_QUERY.search(key) and value:result.add(key.lower()+':'+value)
    return result


def normalized_path(path):
    path=urlsplit(path or '').path
    path=_UUID.sub('{id}',path)
    return _RESOURCE.sub(lambda m:'/'+m[1]+'/{id}' if m[2].isdigit() or len(m[2])>=20 else m[0],path)


def entropy(values):
    counts=Counter(values);n=sum(counts.values())
    return -sum(count/n*math.log2(count/n) for count in counts.values()) if n else 0.0


def canonical(events):
    """Same policy hop cannot silently contain contradictory decision results."""
    results={}
    for event in events:
        if event['stream']=='opa' and event.get('req_id') and isinstance(event.get('decision'),bool):
            key=ab.event_key(event)
            if key in results and results[key] is not event['decision']:
                raise ValueError('Conflicting OPA decisions for one request/policy hop')
            results[key]=event['decision']
    return _DEDUPLICATE(events)


def window_features(timeline,events,start,end):
    events=canonical(events)
    http=[e for e in events if e['stream']=='envoy']
    opa=[e for e in events if e['stream']=='opa']
    codes=[str(e['code']) for e in http if str(e.get('code','')).isdigit() and 100<=int(e['code'])<=599]
    paths=[normalized_path(e['path']) for e in http if e.get('path')]
    gaps=[b['ts']-a['ts'] for a,b in zip(http,http[1:])]
    mean=statistics.mean(gaps) if gaps else 0.0
    reads=sum(e.get('method') in ('GET','HEAD','OPTIONS') for e in http)
    writes=sum(e.get('method') in ('POST','PUT','PATCH','DELETE') for e in http)
    sizes=[e['bytes'] for e in http if e.get('bytes') is not None]
    times=sorted(e['rt'] for e in http if e.get('rt') is not None)
    objects=set().union(*(object_ids(e.get('path')) for e in http)) if http else set()
    if objects-set(timeline.first_object):
        raise ValueError('HTTP object history must use the same parser as the current window')
    new=sum(timeline.first_object[o]>=start for o in objects)
    decisions=[e for e in opa if isinstance(e.get('decision'),bool)]
    valid=[ab.pair(e) for e in opa if ab.pair(e)]
    edges=set(valid)
    if edges-set(timeline.first_pair):raise ValueError('Missing causal pair history')
    known=[edge for edge in valid if ab.cloud(edge[0]) and ab.cloud(edge[1])]
    crossed={edge for edge in known if ab.cross(edge)}
    denies=sum(e['decision'] is False for e in decisions)
    result=dict(n_req=len(http),pct_4xx=sum(c.startswith('4') for c in codes)/len(codes) if codes else 0.0,
        pct_5xx=sum(c.startswith('5') for c in codes)/len(codes) if codes else 0.0,
        n_path=len(set(paths)),path_entropy=round(entropy(paths),4),
        rw_ratio=reads/writes if writes else float(reads),gap_mean=round(mean,4),
        gap_cv=round(statistics.pstdev(gaps)/mean,4) if len(gaps)>1 and mean>0 else 0.0,
        bytes_sum=sum(sizes),bytes_max=max(sizes) if sizes else 0.0,
        rt_p95=times[min(len(times)-1,int(.95*len(times)))] if times else 0.0,
        n_obj=len(objects),n_obj_new=new,frac_obj_new=round(new/len(objects),4) if objects else 0.0,
        b_n_dst=len({edge[1] for edge in edges}),b_n_pair=len(edges),
        b_pair_new_entity=sum(timeline.first_pair[e]>=start for e in edges),
        b_pdp_deny_count=denies,b_pdp_deny_rate=denies/len(decisions) if decisions else float('nan'),
        b_xcloud_ratio=sum(ab.cross(edge) for edge in known)/len(known) if known else float('nan'),
        b_xcloud_pair_new_entity=sum(timeline.first_pair[e]>=start for e in crossed) if known else float('nan'),
        qa_n_http=len(http),qa_n_opa=len(opa),
        qa_decision_coverage=len(decisions)/len(opa) if opa else 0.0,
        qa_principal_coverage=len(valid)/len(opa) if opa else 0.0,
        qa_cloud_coverage=len(known)/len(opa) if opa else 0.0,
        qa_http_missing_id=sum(not e.get('req_id') for e in http),
        qa_opa_missing_id=sum(not e.get('req_id') for e in opa))
    # Explicitly secondary temporal graph features, not replacements for original B.
    transitions=[value for _,value in timeline.transitions[
        bisect_left(timeline.transition_ts,start):bisect_left(timeline.transition_ts,end)]]
    unique=set(transitions)
    result.update(b_pair_rare_30m=sum(ab.rare(e,timeline.pair_times,start,1800) for e in edges),
        b_pair_rare_2h=sum(ab.rare(e,timeline.pair_times,start,7200) for e in edges),
        b_xcloud_pair_rare_30m=sum(ab.rare(e,timeline.pair_times,start,1800) for e in crossed) if known else float('nan'),
        b_edge_entropy=entropy(valid),
        b_transition_new_entity=sum(timeline.first_transition[t]>=start for t in unique),
        b_transition_rare_30m=sum(ab.rare(t,timeline.transition_times,start,1800) for t in unique),
        b_transition_entropy=entropy(transitions))
    return result


def strict_opa_parser(sid_map, trace_user=None):
    """Unknown log-label values must not become an explicit PDP denial."""
    parser=_OPA_PARSER(sid_map,trace_user)
    def parse(raw):
        record=json.loads(raw)
        labels=record.get('labels') or {}
        if labels.get('opa_result') not in ('true','false'):
            record['labels']={k:v for k,v in labels.items() if k!='opa_result'}
        return parser(json.dumps(record))
    return parse
