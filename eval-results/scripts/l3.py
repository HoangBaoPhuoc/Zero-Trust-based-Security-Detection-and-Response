"""L3 over the 24 h of G3. sample every 60 s until killed: usage: l3.py run <out.jsonl> | l3.py du <out.jsonl> | l3.py report <out.jsonl> <start epoch> <end epoch>
CPU/memory from metrics-server for every container of both clusters; sidecar = container istio-proxy that is not an ingress gateway. Loki bytes/lines from its own counters, disk from df (every 30 min) and du (start, end)."""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); from evallib import *
import statistics as st, datetime
CX = ('ctx-aws', 'ctx-openstack'); CPU = lambda s: float(s[:-1])/{'n': 1e9, 'u': 1e6, 'm': 1e3}[s[-1]] if s[-1] in 'num' else float(s)
MEM = lambda s: float(re.match(r'\d+', s)[0])*{'Ki': 1/1024, 'Mi': 1, 'Gi': 1024, '': 1/1048576}[re.sub(r'\d', '', s)]
raw = lambda c, u, t=25: subprocess.run(['kubectl', '--context', c, 'get', '--raw', u], capture_output=True, text=True, timeout=t).stdout
def one():
    t = time.time(); o = dict(t=round(t, 1))
    for c in CX:
        P = json.loads(raw(c, '/apis/metrics.k8s.io/v1beta1/pods'))['items']; N = json.loads(raw(c, '/apis/metrics.k8s.io/v1beta1/nodes'))['items']; a = dict(sc_cpu=0, sc_mem=0, sc_n=0, all_cpu=0, all_mem=0, all_n=0, node_cpu=sum(CPU(n['usage']['cpu']) for n in N), node_mem=sum(MEM(n['usage']['memory']) for n in N))
        for p in P:
            for k in p['containers']:
                u, m = CPU(k['usage']['cpu']), MEM(k['usage']['memory']); a['all_cpu'] += u; a['all_mem'] += m; a['all_n'] += 1
                if k['name'] == 'istio-proxy' and 'gateway' not in p['metadata']['name']: a['sc_cpu'] += u; a['sc_mem'] += m; a['sc_n'] += 1
        o[c[4:]] = {k: round(v, 5) for k, v in a.items()}
    pod = [p['metadata']['name'] for p in json.loads(raw('ctx-aws', '/api/v1/namespaces/plg-stack/pods'))['items'] if p['metadata']['name'].startswith('loki')][0]; m = raw('ctx-aws', f'/api/v1/namespaces/plg-stack/pods/{pod}:3100/proxy/metrics')
    o['loki'] = {n: sum(float(v) for v in re.findall(rf'^{n}(?:\{{[^}}]*\}})? (\S+)', m, re.M)) for n in ('loki_distributor_bytes_received_total', 'loki_distributor_lines_received_total', 'loki_discarded_samples_total', 'process_start_time_seconds')}
    return o
def loki_exec(*cmd, timeout=120):
    pod = [p['metadata']['name'] for p in json.loads(raw('ctx-aws', '/api/v1/namespaces/plg-stack/pods'))['items'] if p['metadata']['name'].startswith('loki')][0]
    r = subprocess.run(['kubectl', '--context', 'ctx-aws', '-n', 'plg-stack', 'exec', pod, '--', *cmd], capture_output=True, text=True, timeout=timeout); assert r.returncode == 0, r.stderr[:200]; return r.stdout.splitlines()
def disk():
    """KiB used on the node disk that holds /loki (cheap; du walks ~700k small files and takes minutes, so it is only run by `du` at both ends)"""
    return {'node_disk_used_kib': int(loki_exec('df', '-k', '/loki')[-1].split()[2])}
def du():
    t = time.time(); o = {l.split()[1]: int(l.split()[0]) for l in loki_exec('du', '-sk', '/loki', timeout=1500)}; return dict(t=round(t, 1), took=round(time.time()-t), du_kib=o)
if __name__ == '__main__':
    F = sys.argv[2] if len(sys.argv) > 2 else None
    if sys.argv[1] == 'once': print(json.dumps(one())); print(disk())
    elif sys.argv[1] == 'du': o = du(); append(F, o); print(json.dumps(o))
    elif sys.argv[1] == 'run':
        i = 0
        while True:
            t = time.time()
            try:
                o = one()
                if i % 30 == 0: o['disk'] = disk()
                append(F, o)
            except Exception as e: append(F, dict(t=t, err=repr(e)[:200]))
            i += 1; time.sleep(max(0, 60-(time.time()-t)))
    else:
        a, b = map(float, sys.argv[3:5]); L = [json.loads(l) for l in open(F)]; X = [x for x in L if a <= x['t'] <= b and 'aws' in x]; res = dict(start=a, end=b, hours=round((b-a)/3600, 3), samples=len(X), failed_samples=sum('err' in x for x in L if a <= x['t'] <= b))
        cap = {c[4:]: {'cpu': sum(CPU(n['status']['capacity']['cpu']) for n in I), 'mem': sum(MEM(n['status']['capacity']['memory']) for n in I)} for c in CX for I in [json.loads(raw(c, '/api/v1/nodes'))['items']]}
        for c in ('aws', 'openstack'):
            Y = [x[c] for x in X]; f = lambda k: st.mean(y[k] for y in Y)
            res[c] = dict(sidecars=st.median(y['sc_n'] for y in Y), sidecar_cpu_mean=round(f('sc_cpu'), 4), sidecar_cpu_max=max(y['sc_cpu'] for y in Y), sidecar_mem_mib_mean=round(f('sc_mem'), 1), pods_cpu_mean=round(f('all_cpu'), 4), pods_mem_mib_mean=round(f('all_mem'), 1), node_cpu_mean=round(f('node_cpu'), 4), node_mem_mib_mean=round(f('node_mem'), 1), capacity_cpu=cap[c]['cpu'], capacity_mem_mib=round(cap[c]['mem'], 1),
                sidecar_share_of_pods_cpu=round(100*f('sc_cpu')/f('all_cpu'), 1), sidecar_share_of_pods_mem=round(100*f('sc_mem')/f('all_mem'), 1), sidecar_share_of_node_cpu=round(100*f('sc_cpu')/f('node_cpu'), 1), sidecar_share_of_node_mem=round(100*f('sc_mem')/f('node_mem'), 1), sidecar_share_of_capacity_cpu=round(100*f('sc_cpu')/cap[c]['cpu'], 2), sidecar_share_of_capacity_mem=round(100*f('sc_mem')/cap[c]['mem'], 2))
        def inc(k):          # counter increase, resets included
            t = 0; p = None
            for x in X: v = x['loki'][k]; t += 0 if p is None else (v-p if v >= p else v); p = v
            return t
        res['loki'] = dict(bytes=inc('loki_distributor_bytes_received_total'), lines=inc('loki_distributor_lines_received_total'), discarded=inc('loki_discarded_samples_total'), restarts=len({x['loki']['process_start_time_seconds'] for x in X})-1, du=[x for x in L if 'du_kib' in x], disk=[(x['t'], x['disk']) for x in X if 'disk' in x][::max(1, len([1 for x in X if 'disk' in x])-1)])
        ev('L3').joinpath('summary.json').write_text(json.dumps(res, indent=1)); print(json.dumps(res, indent=1))
