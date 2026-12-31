"""who wrote every object that changed (metadata.managedFields), live; and whether the incident-analyzer account can write. writes F4/k8s-doichieu.json"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import collections
R = json.load(open(EV/'F4/k8s-doichieu-chi-tiet.json')); X = [r for r in R if r['change'] != 'mất' and r['cls'] != 'tự nhiên' or r['change'] == 'đổi']; M = collections.defaultdict(set); T0 = open(EV/'PREP/snapshot-before/taken-at.txt').read().strip().split()[-1]
for r in X:
    o = subprocess.run(['kubectl','--context','ctx-'+r['cluster'],'get',r['resource'],r['name'],*([] if r['ns'] == '-' else ['-n',r['ns']]),'-o','json','--show-managed-fields'], capture_output=True, text=True, timeout=60).stdout
    if not o: M['(không còn)'].add(f"{r['cluster']} {r['resource']} {r['ns']}/{r['name']}"); continue
    for f in json.loads(o)['metadata'].get('managedFields', []):
        if f.get('time', '') >= T0: M[f['manager']].add(f"{r['cluster']} {r['resource']} {r['ns']}/{r['name']}")
for k, v in sorted(M.items(), key=lambda x: -len(x[1])): print(k, len(v), sorted(v)[:3])
n = collections.Counter((r['cluster'], 'tự nhiên' if r['cls'] == 'tự nhiên' else 'eval' if r['cls'] == 'eval' else 'chưa rõ' if r['cls'] == 'chưa rõ' else 'bước ở mục 4', r['change']) for r in R); ia = [k for k in M if 'incident' in k.lower()]
json.dump(dict(truoc=T0, sau=open(EV/'PREP/snapshot-sau-khoi3/taken-at.txt').read().strip(), dem=[dict(cum=a, loai=b, thay_doi=c, so=v) for (a, b, c), v in sorted(n.items())], chua_ro=sum(v for k, v in n.items() if k[1] == 'chưa rõ'), do_incident_analyzer=sum(len(M[k]) for k in ia), nguoi_ghi={k: len(v) for k, v in M.items()}, cach_xac_dinh='so nội dung đối tượng của hai ảnh chụp; người ghi lấy từ metadata.managedFields; quyền ghi thử bằng kubectl auth can-i'), open(EV/'F4/k8s-doichieu.json', 'w'), indent=1, ensure_ascii=False)
