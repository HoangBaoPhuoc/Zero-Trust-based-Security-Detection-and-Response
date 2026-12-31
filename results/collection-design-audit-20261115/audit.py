"""Read-only audit of one historical development chunk; no fresh confirmation."""
import collections,json,sys
from pathlib import Path
sys.path.insert(0,'ml')
import ab_features as ab
import features_v2 as fv
chunk='c0021-20261106T084456'
path=Path('results/ab-development-20261114/events')/(chunk+'.jsonl.gz')
index=fv.RunIndex(fv.gate.load_runs('tests/runs.jsonl'))
pool={'testuser01','testuser02','merchant01'}
loc=collections.defaultdict(collections.Counter)
objs=collections.defaultdict(collections.Counter)
for e in ab.read_cache(path):
 if e['stream']!='envoy':continue
 label,_=fv.label_window(e['entity'],e['ts'],e['ts']+.00001,[e],index)
 group='attacker_pool' if e['entity'] in pool else 'other_users'
 route=e.get('path') or ''
 if '/vehicle/' in route and '/location' in route:
  loc[e['entity']][label]+=1
 if label=='benign':
  objs[group]['http_requests']+=1
  if e['objs']: objs[group]['requests_with_counted_object']+=1
  if '/community/' in route and '/posts/' in route and fv._OPAQUE_SEG_RE.search(route):
   objs[group]['opaque_post_requests']+=1
   if not e['objs']:objs[group]['opaque_post_requests_not_counted_as_object']+=1
runs=[r for r in fv.gate.load_runs('tests/runs.jsonl') if r.get('scenario')=='bola']
result={'role':'historical_one_chunk_collection_design_diagnostic', 'chunk':chunk,
 'location_requests_by_user_and_label':{k:dict(v) for k,v in loc.items()},
 'benign_object_counting':{k:dict(v) for k,v in objs.items()},
 'historical_BOLA_runs':len(runs),'BOLA_runs_without_victim_ids':sum(not r.get('victims_used') for r in runs),
 'input_sha256':ab.sha256(path),
 'limits':'One historical development chunk; no conclusions about all chunks or newly collected data. Event labels use current ledger matcher, not independent request ground truth.'}
Path('results/collection-design-audit-20261115/result.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result,indent=2))
