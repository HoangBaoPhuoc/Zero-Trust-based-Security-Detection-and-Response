"""E4: network share of a call = caller sidecar outbound duration - callee sidecar inbound duration, joined on x-request-id."""
from lib3 import *
import statistics as st, csv
O = ev('E4'); T = {'cung_cum': ('/', 'outbound|80||crapi-web', 'crapi-web-'), 'cung_cum_community': ('/community/api/v2/community/posts/recent', 'outbound|8087||crapi-community', 'crapi-community-'), 'lien_cloud': ('/identity/api/v2/user/dashboard', 'outbound|30090||crapi-identity-openstack', 'crapi-identity-')}
nodeport(True); W = {}
try:
    push()
    for k, (p, _, _) in T.items(): r = k6(10, p, 10, 160); W[k] = r; append(O/'load.jsonl', dict(kind=k, **r)); print(k, r.get('n'), r.get('p50'), r.get('failed_rate'), flush=True); time.sleep(10)
finally: wipe(); nodeport(False)
(O/'rtt.txt').write_text('\n'.join(f'== {h}: {c}\n' + SH(f'n {h} "{c}"').stdout for h, c in (('aws_gateway', 'ping -c 200 -i 0.2 -q 10.200.0.2 || ping -c 200 -i 0.2 -q 192.168.101.1'), ('aws_master', 'ping -c 200 -i 0.2 -q 192.168.101.11'), ('aws_master', 'ping -c 200 -i 0.2 -q 10.10.1.11'))))
time.sleep(60); q = lambda x, p: sorted(x)[min(len(x)-1, int(-(-p*len(x)//1))-1)]; S = {}
w = csv.writer(open(O/'pairs.csv', 'w')); w.writerow(['loai','request_id','ben_goi_ms','ben_nhan_ms','duong_di_ms'])
for k, (p, up, pod) in T.items():
    a, b = W[k]['start']-1, W[k]['end']+5
    cal = {}; rec_ = {}
    for _, l, s in loki('{job="envoy-access", namespace="crapi", pod=~"bff-.*"} |= "%s"' % up, a, b): d = json.loads(l); cal[d['trace_id']] = float(d['response_time'])
    for _, l, s in loki('{job="envoy-access", namespace="crapi", pod=~"%s.*"} |= "inbound|"' % pod, a, b): d = json.loads(l); rec_[d['trace_id']] = float(d['response_time'])
    both = [(i, cal[i], rec_[i], cal[i]-rec_[i]) for i in cal if i in rec_]; [w.writerow([k, *x]) for x in both]; x = [r[3] for r in both]
    S[k] = dict(n=len(x), caller_only=len(cal)-len(x), net_p50=q(x,.5), net_p95=q(x,.95), net_p99=q(x,.99), caller_p50=q([r[1] for r in both],.5), callee_p50=q([r[2] for r in both],.5), negative=sum(v < 0 for v in x)) if x else dict(n=0, caller=len(cal), callee=len(rec_))
    log_run('E4', k, a, b, len(x), **{y: v for y, v in S[k].items() if y != 'n'}); print(k, S[k], flush=True)
(O/'summary.json').write_text(json.dumps(S, indent=1)); print((O/'rtt.txt').read_text())
