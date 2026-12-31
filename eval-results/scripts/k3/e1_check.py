"""E1 sanity: the three configurations really differ. Saves evidence/E1/kiem-tra-cau-hinh.txt; exit 1 when one is not what it claims."""
import sys; sys.path.insert(0, str(__import__('pathlib').Path(__file__).resolve().parents[1])); from evallib import *
K = ['kubectl','--context','ctx-aws','-n','eval-bench']; out, bad = [], 0
def sh(*a, i=None): return subprocess.run(K+list(a), capture_output=True, text=True, input=i, timeout=120)
def get(cli, svc, n=20):
    js = "import http from 'k6/http'; export const options={iterations:%d,vus:1}; export default function(){ const r=http.get('http://%s.eval-bench.svc.cluster.local/'); console.log('ST '+r.status+' '+(r.headers['Server']||'')) }" % (n, svc)
    p = sh('exec','-i',f'deploy/{cli}','-c','k6','--','k6','run','--quiet','--no-usage-report','-', i=js); return re.findall(r'ST (\d+) ?(\w*)', p.stdout + p.stderr)
def opa(): return sum(sh('logs',x,'-c','opa','--since=60s').stdout.count('"decision_id"') for x in sh('get','pod','-l','app=opa','-o','name').stdout.split())
for cli, svc, want_opa in (('client0','svc0',False),('client1','svc1',False),('client1','svc2',True)):
    b = opa(); r = get(cli, svc); time.sleep(4); d = opa() - b; ok = len(r) == 20 and all(x[0] == '200' for x in r) and (d >= 20) == want_opa; bad += not ok
    n = len(json.loads(sh('get','pod','-l',f'app={svc}','-o','json').stdout)['items'][0]['spec']['containers']); out.append(f'{svc}: {len(r)} yeu cau, ma {sorted(set(x[0] for x in r))}, {n} container, quyet dinh OPA moi {d} -> {"DAT" if ok else "HONG"}')
p = get('client0','svc1',3); strict = all(x[0] != '200' for x in p); bad += not strict; out.append(f'client0 (khong sidecar) -> svc1: {p or "khong ket noi duoc"} -> {"DAT, mTLS STRICT" if strict else "HONG"}')
c = subprocess.run(['bash','-c',"kubectl --context ctx-aws -n eval-bench exec deploy/svc1 -c istio-proxy -- pilot-agent request GET certs"], capture_output=True, text=True).stdout; s = sorted(set(re.findall(r'spiffe://[^"]+', c))); out.append(f'SVID cua svc1: {s}'); bad += 'spiffe://ztlab.local/eval/svc' not in s
print('\n'.join(out)); (ev('E1')/'kiem-tra-cau-hinh.txt').write_text('\n'.join(out) + '\n'); sys.exit(bool(bad))
