"""Collection quality requires matched behavior as well as HTTP/log health."""
from collections import defaultdict
import math

from matched_bola_v2 import validate_balance


def validate(rows,plan):
    result=validate_balance(rows,plan)
    problems=result['problems']
    episodes={}
    pairs=defaultdict(dict)
    for e in plan:
        if e['episode_id'] in episodes:problems.append('duplicate planned episode')
        episodes[e['episode_id']]=e
        if e['label'] in pairs[e['pair_id']]:problems.append('duplicate pair arm')
        pairs[e['pair_id']][e['label']]=e
        if (e['owner']==e['actor']) != (e['label']=='benign'):
            problems.append('owner relation contradicts planned arm')
    if not pairs:problems.append('no matched pairs')
    for pid,arms in pairs.items():
        if set(arms)!= {'benign','attack'}:
            problems.append('missing own/foreign arm: '+pid);continue
        for key in ['actor','workflow','pattern','familiarity','request_count','distinct_objects','expected_new_objects','intervals']:
            if arms['benign'][key]!=arms['attack'][key]:problems.append('unmatched '+key+': '+pid)
    coverage=defaultdict(set)
    for r in rows:
        if r.get('phase')!='measurement':continue
        origin_v4 = r.get('label_contract') == 'request-origin-v4'
        if origin_v4:
            if r.get('origin_label') != r.get('verified_label'):
                problems.append('origin label contract mismatch')
            allowed = ({'own_read_verified'} if r.get('origin_label') == 'benign'
                       else {'unauthorized_read_verified', 'denied_or_unavailable'})
            if r.get('actual_outcome') not in allowed:
                problems.append('unverified v4 request validity/outcome')
        if (not origin_v4 and r.get('http_code')!=200) or r.get('curl_exit')!=0:
            problems.append('measured request did not succeed: '+str(r.get('request_id')))
        if not r.get('request_id'):problems.append('missing request ID')
        if (r.get('method')!='GET' or not r.get('object_id')
            or str(r['object_id']) not in r.get('path','')):
            problems.append('missing observed object/action: '+str(r.get('request_id')))
        digest=r.get('response_sha256','')
        if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):
            problems.append('missing verified response evidence: '+str(r.get('request_id')))
        if (r.get('owner')==r.get('entity')) != (r.get('verified_label')=='benign'):
            problems.append('recorded owner relation contradicts verified arm')
        coverage[r['entity'],r['workflow'],r['pattern'],r['familiarity']].add(r.get('verified_label'))
    for key,labels in coverage.items():
        if labels!= {'benign','attack'}:problems.append('actor/workflow lacks matched classes: '+str(key))
    # Check observations, not only declared scheduling/familiarity metadata.
    measured=[r for r in rows if r.get('phase')=='measurement']
    valid_times=all(isinstance(r.get(k),(int,float)) and not isinstance(r.get(k),bool)
                    and math.isfinite(r[k]) and r[k]>=0 for r in measured for k in ('start','end'))
    if not valid_times:
        problems.append('missing or invalid measured timestamps')
    else:
        ordered=sorted(measured,key=lambda r:r['start'])
        seen=defaultdict(set)
        prior=None
        for r in ordered:
            if r['end']<r['start']:problems.append('negative request duration')
            key=(r['workflow'],r['object_id'])
            first=key not in seen[r['entity']]
            if r.get('object_first_direct_read') is not first:
                problems.append('observed direct-read history contradicts familiarity')
            seen[r['entity']].add(key)
            if prior:
                if r['start']<prior['end']:problems.append('overlapping measured requests')
                if r['episode_id']!=prior['episode_id'] and r['start']-prior['end']<300:
                    problems.append('insufficient episode washout for 300s windows')
            prior=r
        by=defaultdict(list)
        for r in ordered:by[r['episode_id']].append(r)
        for eid,data in by.items():
            episode=episodes.get(eid)
            if not episode:continue
            actual=[b['start']-a['end'] for a,b in zip(data,data[1:])]
            if len(actual)!=len(episode['intervals']) or any(
                abs(observed-planned)>max(5.,.25*planned)
                for observed,planned in zip(actual,episode['intervals'])):
                problems.append('observed request pacing differs from plan: '+eid)
    result['timing_tolerance']='max(5 seconds, 25% planned pause), measured end-to-next-start'
    result['passed']=not problems
    result['matched_pairs']=len(pairs)
    result['coverage_cells']=len(coverage)
    return result

