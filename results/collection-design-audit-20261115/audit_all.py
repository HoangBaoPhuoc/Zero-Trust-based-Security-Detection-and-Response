"""Read-only historical development audit; excludes confirmation and c0023+."""
import collections,json,sys
from pathlib import Path
sys.path.insert(0,'ml')
import ab_features as ab
import features_v2 as fv
index=fv.RunIndex(fv.gate.load_runs('tests/runs.jsonl'))
pool={'testuser01','testuser02','merchant01'}
totals=collections.defaultdict(collections.Counter)
chunks=[]
for path in sorted(Path('results/ab-development-20261114/events').glob('*.jsonl.gz')):
 if path.name[:5]>'c0022':continue
 local=collections.defaultdict(collections.Counter)
 for e in ab.read_cache(path):
  if e['stream']!='envoy':continue
  label,_=fv.label_window(e['entity'],e['ts'],e['ts']+.00001,[e],index)
  group='attacker_pool' if e['entity'] in pool else 'other_users'
  route=e.get('path') or ''
  if '/vehicle/' in route and '/location' in route:
   local[group]['location_'+label]+=1
  if label=='benign':
   local[group]['benign_http_requests']+=1
   if e['objs']:local[group]['benign_requests_with_counted_object']+=1
   if '/community/' in route and '/posts/' in route and fv._OPAQUE_SEG_RE.search(route):
    local[group]['benign_opaque_post_requests']+=1
    if not e['objs']:local[group]['benign_opaque_posts_not_counted']+=1
 for g,c in local.items():totals[g].update(c)
 chunks.append({'chunk':path.name.removesuffix('.jsonl.gz'),'counts':{k:dict(v) for k,v in local.items()},'sha256':ab.sha256(path)})
r={'role':'historical_development_collection_design_audit','chunk_count':len(chunks),'counts':{k:dict(v) for k,v in totals.items()},'chunks':chunks,'limits':'Request-level labels use existing matcher, not independent ownership reconstruction. Covers historical development caches only; no new confirmation inspected. Benign means outside attack/noise run; account-level traffic may overlap in time.'}
Path('results/collection-design-audit-20261115/all-development-result.json').write_text(json.dumps(r,indent=2))
print(json.dumps({k:v for k,v in r.items() if k!='chunks'},indent=2))
