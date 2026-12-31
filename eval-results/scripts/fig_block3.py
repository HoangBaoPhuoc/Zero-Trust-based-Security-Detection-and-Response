"""Block 3 figures and summaries, only from evidence files. usage: fig_block3.py [e2|e1|e3|e4|k1|k3|g2 ...]   (EV_DIR / FIG_DIR override folders for a dry run)"""
import sys; sys.path.insert(0, __file__.rsplit('/',1)[0]); import os, evallib
if os.environ.get('EV_DIR'): evallib.EV = evallib.Path(os.environ['EV_DIR'])
from figs import *
import csv, statistics as st, datetime
from matplotlib.ticker import FuncFormatter, NullLocator
EV = evallib.EV; FIG = Path(os.environ.get('FIG_DIR', E/'figures')); FIG.mkdir(exist_ok=True)
C = ['#2a78d6', '#eb6834', '#4a3aa7']; M = ['o', 's', '^']; LS = ['-', '--', ':']            # validated together (all pairs); marker and dash carry the identity in black and white
INK, MUTE = '#191919', '#666666'
plt.rcParams.update({'text.color': INK, 'axes.labelcolor': INK, 'xtick.color': MUTE, 'ytick.color': MUTE, 'axes.edgecolor': '#bbbbbb', 'axes.axisbelow': True, 'lines.linewidth': 2, 'lines.markersize': 6.5, 'legend.frameon': False, 'axes.titlesize': 9.5, 'axes.titleweight': 'bold', 'axes.titlelocation': 'left'})
vn = lambda v, d=None: (f'{v:,.{d}f}' if d is not None else f'{v:,.10g}').replace(',', '_').replace('.', ',').replace('_', '.')
def out(fig, name): fig.tight_layout(); fig.savefig(FIG/f'{name}.pdf'); fig.savefig(FIG/f'{name}.png', dpi=220); plt.close(fig); print('figure', name)
def rows(p): return [json.loads(l) for l in open(EV/p)] if (EV/p).exists() else []
def num(ax, y=True, x=False):
    if y: ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: vn(round(v, 6))))
    if x: ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: vn(round(v, 6))))
q = lambda x, p: sorted(x)[min(len(x)-1, max(0, int(-(-p*len(x)//1))-1))] if x else None
CPU = lambda s: float(s[:-1])/{'n': 1e9, 'u': 1e6, 'm': 1e3}[s[-1]] if s[-1] in 'num' else float(s)              # cores
MEM = lambda s: float(re.match(r'\d+', s)[0])*{'Ki': 1/1024, 'Mi': 1, 'Gi': 1024, '': 1/1048576}[re.sub(r'\d', '', s)]     # MiB
iso = lambda s: datetime.datetime.fromisoformat(s.replace('Z', '+00:00')).timestamp()
ALL = rows('E2/load.jsonl'); CUT = [r for r in ALL if r.get('aborted') or r.get('error') or not r.get('n')]          # ended by a stop condition of 2.3 during warm-up: no measured minute
LOAD = [r for r in ALL if r not in CUT]; RATE = sorted({r['rate'] for r in ALL}); GOOD = sorted({r['rate'] for r in LOAD}); STOP = sorted({r['rate'] for r in CUT} - set(GOOD)); SAMP = rows('E2/sampler.jsonl')
def leg(ax): ax.legend(loc='lower right', bbox_to_anchor=(1.01, .97), ncol=3, fontsize=8, columnspacing=1.2, handlelength=2.4)          # above the plot, never over the data
def logy(ax): ax.set_yscale('log'); num(ax); ax.yaxis.set_minor_formatter(FuncFormatter(lambda v, _: vn(round(v, 6)) if str(f'{v:e}')[0] in '25' else ''))
def xr(ax, lv=None): lv = lv or RATE; ax.set_xscale('log'); ax.set_xticks(lv); ax.xaxis.set_minor_locator(NullLocator()); ax.set_xticklabels([('\n' if v == 90 else '')+vn(v) for v in lv])          # 90 sits next to 100 on the log axis: one line lower
def line(ax, i, x, reps, label):
    """median of the runs as a line, every run as a faint dot"""
    for a, ys in zip(x, reps): ax.plot([a]*len(ys), ys, M[i], color=C[i], alpha=.3, ms=4, mew=0)
    ax.plot(x, [st.median(y) if y else float('nan') for y in reps], LS[i], marker=M[i], color=C[i], mec='white', mew=1, label=label)
def meas(r): return (r['start'] + (r.get('warm', 30) if r not in CUT else 5)), r['end']
def top(r, match, what):
    """mean over the samples taken inside the measured minute, summed over the pods that match"""
    a, b = meas(r); g = {}
    for s in SAMP:
        if s['kind'] == 'top' and a+10 <= iso(s['at']) <= b+15 and match(s): g.setdefault((s['c'], s['pod'], s['cont']), {})[s['at']] = (CPU if what == 'cpu' else MEM)(s[what])
    return sum(st.mean(v.values()) for v in g.values()) if g else None
def reps(f, cut=False): return [[v for v in (f(r) for r in (ALL if cut else LOAD) if r['rate'] == k) if v is not None] for k in RATE]
def repg(f): return [[v for v in (f(r) for r in LOAD if r['rate'] == k) if v is not None] for k in GOOD]
def shade(ax, txt=False):
    if not STOP: return
    ax.axvspan((max(GOOD)*STOP[0])**.5, RATE[-1]*1.25, color='#efefef', zorder=0, lw=0); ax.set_xlim(RATE[0]/1.2, RATE[-1]*1.25)
    if txt: ax.text((STOP[0]*RATE[-1])**.5, .5, 'Dừng sau khoảng 37 giây:\np99 vượt 5 giây', transform=ax.get_xaxis_transform(), ha='center', va='center', fontsize=8, color=MUTE)
def peak(r, match):
    a, b = meas(r); v = [CPU(s['cpu']) for s in SAMP if s['kind'] == 'top' and a+10 <= iso(s['at']) <= b+20 and match(s)]
    return max(v) if v else None
def app(prefix, ns, cont=None, c='ctx-aws'): return lambda s: s['c'] == c and s['ns'] == ns and s['pod'].startswith(prefix) and (cont is None or s['cont'] == cont)
def e2():
    n = [sum(r['n'] for r in LOAD if r['rate'] == k) for k in RATE]; fig, ax = plt.subplots(3, 1, figsize=(6.3, 7.4), sharex=True)
    for i, p in enumerate(('p50', 'p95', 'p99')): line(ax[0], i, RATE, reps(lambda r: r[p]), p)
    ax[0].set_ylabel('Độ trễ (ms)'); logy(ax[0]); leg(ax[0]); ax[0].set_title('Độ trễ của yêu cầu'); shade(ax[0], True)
    W = {(x['rate'], x['rep']): x for x in rows('E2/tu-nhat-ky.jsonl')}; w = lambda r, k: (W.get((r['rate'], r['rep'])) or {}).get(k)
    line(ax[1], 0, RATE, reps(lambda r: w(r, 'ok_s'), True), 'Hoàn thành (HTTP 200)'); ax[1].plot(RATE, RATE, color=MUTE, lw=1, ls=(0, (1, 2)), label='Mức tải gửi vào')
    ax[1].set_yscale('log'); ax[1].set_yticks([10, 25, 50, 100, 200, 400]); num(ax[1]); ax[1].yaxis.set_minor_locator(NullLocator()); ax[1].set_ylabel('Yêu cầu/giây'); leg(ax[1]); ax[1].set_title('Thông lượng'); shade(ax[1])
    for i, (l, f) in enumerate((('Istio ingressgateway', app('istio-ingressgateway', 'istio-system')), ('WAF', app('waf-', 'crapi', 'waf')), ('BFF', app('bff-', 'crapi', 'bff')))): line(ax[2], i, RATE, reps(lambda r: peak(r, f), True), l)
    ax[2].axhline(.3, color=MUTE, lw=1, ls=(0, (1, 2))); ax[2].annotate('giới hạn CPU của BFF: 0,3 nhân', (RATE[0], .3), xytext=(0, 4), textcoords='offset points', fontsize=8, color=MUTE)
    ax[2].set_ylabel('CPU cao nhất (nhân)'); ax[2].set_ylim(bottom=0); num(ax[2]); leg(ax[2]); ax[2].set_title('CPU của container chính'); shade(ax[2]); xr(ax[2]); ax[2].set_xlabel('Mức tải (yêu cầu/giây), mỗi mức 3 lần × 60 giây\nn = ' + ' / '.join(vn(v) if v else '–' for v in n) + ''.join(f'\nMức {k}: {c} trong 3 lần bị dừng sớm' for k in GOOD for c in [sum(r['rate'] == k for r in CUT)] if c), fontsize=9)
    out(fig, 'kb2-chiutai'); med = lambda v: (lambda x: round(st.median(x), 4) if x else None)([y for y in v if y is not None])
    T = [dict(rate=k, runs=len([r for r in ALL if r['rate'] == k]), stopped=len([r for r in CUT if r['rate'] == k]), stop_reason=sorted({a for r in CUT if r['rate'] == k for a in r.get('aborted') or []}), n=sum(r['n'] for r in LOAD if r['rate'] == k), **{p: med(r[p] for r in LOAD if r['rate'] == k) for p in ('p50','p95','p99')}, each={p: [round(r[p], 1) for r in LOAD if r['rate'] == k] for p in ('p50','p95','p99')}, failed_pct=med(100*(r['failed_rate'] or 0) for r in LOAD if r['rate'] == k), dropped=sum(r.get('dropped') or 0 for r in LOAD if r['rate'] == k),
        tu_nhat_ky=[{y: v for y, v in x.items() if y not in ('rate',)} for x in W.values() if x['rate'] == k], **{f'{t}_{l}': med(g(r, f) for r in ALL if r['rate'] == k) for t, g in (('cpu_max', peak), ('cpu_tb', lambda r, f: top(r, f, 'cpu')), ('mem_mib', lambda r, f: top(r, f, 'mem'))) for l, f in (('gateway', app('istio-ingressgateway', 'istio-system')), ('waf', app('waf-', 'crapi', 'waf')), ('bff', app('bff-', 'crapi', 'bff')))}) for k in RATE]
    json.dump(T, open(EV/'E2/summary.json', 'w'), indent=1, ensure_ascii=False); [print({k: v for k, v in t.items() if k != 'tu_nhat_ky'}) for t in T]
def e2_log():
    """what the WAF sidecar logged for every run (also the stopped ones): requests, codes, time. Run only when nothing is being measured."""
    f = EV/'E2/tu-nhat-ky.jsonl'; f.unlink(missing_ok=True)
    for r in ALL:
        a, b = meas(r); x = []; code = {}
        for _, l, _ in loki('{job="envoy-access", namespace="crapi", pod=~"waf-.*"} |= "inbound|"', a, b, limit=800):
            d = json.loads(l)
            if d.get('path') == '/': x.append(float(d.get('response_time') or 0)); c = str(d.get('response_code')); code[c] = code.get(c, 0)+1
        o = dict(rate=r['rate'], rep=r['rep'], seconds=round(b-a, 1), n=len(x), codes=code, ok_s=round(code.get('200', 0)/(b-a), 2), p50=q(x, .5), p95=q(x, .95), p99=q(x, .99), dung_som=r in CUT); append(f, o); print(o, flush=True)
def e1():
    R = rows('E1/runs.jsonl'); N = [('0-khong-sidecar', 'Không sidecar'), ('1-mtls', 'Sidecar + mTLS STRICT'), ('2-mtls-opa', 'Sidecar + mTLS + OPA')]; P = ('p50', 'p95', 'p99'); S = {}
    fig, ax = plt.subplots(figsize=(6.3, 3.5))
    for i, (k, l) in enumerate(N):
        X = [r for r in R if r['config'] == k]; S[k] = dict(runs=len(X), n=sum(r['n'] for r in X), rate=X[0]['rate'], dropped=sum(r['dropped'] for r in X), **{p: st.median([r[p] for r in X]) for p in P}, each={p: [r[p] for r in X] for p in P})
        for j, p in enumerate(P):
            x = j + (i-1)*.26; ax.bar(x, S[k][p], .235, color=C[i], hatch=['', '///', '...'][i], edgecolor='white', lw=0, label=l if j == 0 else None); ax.plot([x]*len(X), [r[p] for r in X], 'o', color=INK, ms=3, mfc='white', mew=.9)
            ax.annotate(vn(S[k][p], 2), (x, max(r[p] for r in X)), xytext=(0, 4), textcoords='offset points', ha='center', fontsize=8)
    ax.set_xticks(range(3)); ax.set_xticklabels(P); ax.grid(axis='x', visible=False); ax.set_ylabel('Độ trễ (ms)'); num(ax); ax.margins(y=.12); ax.legend(loc='upper left')
    ax.set_xlabel(f'Cột: trung vị của {S[N[0][0]]["runs"]} lần đo; chấm: từng lần. {vn(S[N[0][0]]["rate"])} yêu cầu/giây, n = ' + ' / '.join(vn(S[k]['n']) for k, _ in N), fontsize=8)
    out(fig, 'kb2-dotre'); a, b, c = (S[k] for k, _ in N); S['them'] = {p: dict(mtls_ms=round(b[p]-a[p], 3), opa_ms=round(c[p]-b[p], 3), tong_ms=round(c[p]-a[p], 3)) for p in P}
    json.dump(S, open(EV/'E1/summary.json', 'w'), indent=1); print(json.dumps(S, indent=1))
def e3_fetch():
    """decision time from the decision log's own metrics: 12 one-second slices inside every measured minute (a sample, to keep Loki's load low)"""
    f = EV/'E3/opa-metrics.csv'; f.parent.mkdir(exist_ok=True)
    if f.exists(): return list(csv.DictReader(open(f)))
    O = []
    for r in LOAD:
        a, _ = meas(r)
        for k in range(12):
            for cl in ('aws', 'openstack'):
                for ts, l, s in loki('{job="opa-decisions", cloud="%s"}' % cl, a+2+5*k, a+3+5*k, limit=800):
                    m = json.loads(l).get('metrics') or {}
                    if m: O.append(dict(rate=r['rate'], rep=r['rep'], cloud=cl, pod=s.get('pod'), ts=ts, eval_ms=m.get('timer_rego_query_eval_ns', 0)/1e6, handler_ms=m.get('timer_server_handler_ns', 0)/1e6, slice=k))
    w = csv.DictWriter(open(f, 'w'), O[0].keys()); w.writeheader(); w.writerows(O); return [{k: str(v) for k, v in o.items()} for o in O]
def e3():
    D = e3_fetch(); aws = [d for d in D if d['cloud'] == 'aws']; g = {}
    for d in aws: g.setdefault((int(d['rate']), int(d['rep'])), []).append(float(d['handler_ms']))
    R3 = sorted({int(d['rep']) for d in aws}); fig, ax = plt.subplots(3, 1, figsize=(6.3, 7.2), sharex=True)
    for i, p in enumerate((.5, .95, .99)): line(ax[0], i, GOOD, [[q(g[(k, n)], p) for n in R3 if (k, n) in g] for k in GOOD], f'p{int(p*100)}')
    ax[0].set_ylabel('Thời gian (ms)'); logy(ax[0]); leg(ax[0]); ax[0].set_title('Thời gian OPA ra một quyết định, cụm AWS')
    nd = {k: [len(g[(k, n)])/12 for n in R3 if (k, n) in g] for k in GOOD}; line(ax[1], 0, GOOD, [nd[k] for k in GOOD], 'Quyết định'); ax[1].set_ylabel('Quyết định/giây'); ax[1].set_ylim(bottom=0); num(ax[1]); ax[1].set_title('Số quyết định mỗi giây, cụm AWS')
    f = app('opa-server', 'crapi', 'opa'); line(ax[2], 0, GOOD, repg(lambda r: top(r, f, 'cpu')), 'CPU'); ax[2].set_ylabel('CPU (nhân)'); ax[2].set_ylim(bottom=0); num(ax[2]); ax[2].set_title('CPU của OPA, tổng các bản sao trên cụm AWS'); xr(ax[2], GOOD)
    ax[2].set_xlabel('Mức tải (yêu cầu/giây)\nSố quyết định đã lấy mẫu: n = ' + ' / '.join(vn(sum(len(g.get((k, n), [])) for n in R3)) for k in GOOD)); out(fig, 'kb2-opa')
    T = [dict(rate=k, cloud=cl, n=len(x), **{f'handler_p{int(100*p)}': round(q([float(d['handler_ms']) for d in x], p), 3) for p in (.5,.95,.99)}, **{f'eval_p{int(100*p)}': round(q([float(d['eval_ms']) for d in x], p), 3) for p in (.5,.95,.99)}, dec_per_s=round(len(x)/12/max(1, len({d['rep'] for d in x})), 1),
         cpu=(lambda v: round(st.median(v), 4) if v else None)([y for y in (top(r, app('opa-server', 'crapi', 'opa', 'ctx-'+cl), 'cpu') for r in LOAD if r['rate'] == k) if y is not None]), mem_mib=(lambda v: round(st.median(v), 1) if v else None)([y for y in (top(r, app('opa-server', 'crapi', 'opa', 'ctx-'+cl), 'mem') for r in LOAD if r['rate'] == k) if y is not None]))
         for k in GOOD for cl in ('aws', 'openstack') for x in [[d for d in D if int(d['rate']) == k and d['cloud'] == cl]] if x]
    json.dump(T, open(EV/'E3/summary.json', 'w'), indent=1); [print(t) for t in T]
def e4():
    D = list(csv.DictReader(open(EV/'E4/pairs.csv'))); fig, ax = plt.subplots(figsize=(6.3, 3.4))
    for i, (k, l) in enumerate((('cung_cum', 'Cùng cụm: BFF → crapi-web'), ('cung_cum_community', 'Cùng cụm: BFF → crapi-community'), ('lien_cloud', 'Liên cloud: BFF (AWS) → crapi-identity (OpenStack)'))):
        x = sorted(float(d['duong_di_ms']) for d in D if d['loai'] == k)
        if not x: continue
        ax.plot([x[0], *x], [100*j/len(x) for j in range(len(x)+1)], LS[i], color=C[i], drawstyle='steps-post', label=f'{l} (n = {vn(len(x))}, p50 = {vn(q(x, .5))} ms)')
    ax.set_xscale('symlog', linthresh=1); ax.set_ylim(0, 101); num(ax, x=True); ax.set_xlabel('Phần đi đường: thời gian bên gọi trừ thời gian bên nhận (ms)'); ax.set_ylabel('Tỷ lệ lời gọi (%)'); ax.legend(loc='upper center', bbox_to_anchor=(.5, -.2), fontsize=8); out(fig, 'kb2-dotre-liencloud')
def rate_of(r, key, pod):
    a, b = r['start'], r['end']; t = 0; ok = False
    for c in ('ctx-aws', 'ctx-openstack'):
        for p in {s['pod'] for s in SAMP if s['kind'] == 'log' and s['c'] == c and s['pod'].startswith(pod)}:
            z = [(s['t'], s[key]) for s in SAMP if s['kind'] == 'log' and s['c'] == c and s['pod'] == p and key in s and a+20 <= s['t'] <= b]
            if len(z) > 1 and z[-1][1] >= z[0][1]: t += (z[-1][1]-z[0][1])/(z[-1][0]-z[0][0]); ok = True
    return t if ok else None
def k1():
    fig, ax = plt.subplots(3, 1, figsize=(6.3, 7.2), sharex=True)
    line(ax[0], 0, GOOD, repg(lambda r: rate_of(r, 'loki_distributor_lines_received_total', 'loki-')), 'Loki nhận'); ax[0].set_ylabel('Dòng/giây'); ax[0].set_ylim(bottom=0); num(ax[0]); ax[0].set_title('Số dòng nhật ký Loki nhận mỗi giây')
    line(ax[1], 0, GOOD, repg(lambda r: top(r, app('loki-', 'plg-stack'), 'cpu')), 'Loki'); line(ax[1], 1, GOOD, repg(lambda r: (lambda a, b: None if a is None else a+(b or 0))(top(r, app('promtail-', 'plg-stack'), 'cpu'), top(r, app('promtail-', 'plg-stack', c='ctx-openstack'), 'cpu'))), 'Promtail (tổng 6 node)')
    ax[1].set_ylabel('CPU (nhân)'); ax[1].set_ylim(bottom=0); num(ax[1]); leg(ax[1]); ax[1].set_title('CPU của Loki và Promtail')
    age = lambda r, cl: (lambda x: st.median(x) if x else None)([s['newest_age'] for s in SAMP if s['kind'] == 'lag' and s['cloud'] == cl and 'newest_age' in s and meas(r)[0] <= s['t'] <= r['end']])
    line(ax[2], 0, GOOD, repg(lambda r: age(r, 'aws')), 'AWS')          # the tested path never reaches OpenStack: its newest line is an idle probe about every 30 s, not a delay
    ax[2].set_ylabel('Giây'); ax[2].set_ylim(bottom=0); num(ax[2]); ax[2].set_title('Tuổi của dòng nhật ký mới nhất truy vấn được, cụm AWS'); xr(ax[2], GOOD); ax[2].set_xlabel('Mức tải (yêu cầu/giây), mỗi mức 3 lần'); out(fig, 'kb4-chiutai-nhatky')
    dis = sorted({k for s in SAMP if s['kind'] == 'log' for k in s if k.startswith(('loki_discarded', 'promtail_dropped'))}); T = []
    for k in GOOD:
        X = [r for r in LOAD if r['rate'] == k]; f = lambda g: (lambda v: round(st.median(v), 4) if v else None)([y for y in (g(r) for r in X) if y is not None])
        T.append(dict(rate=k, lines_s=f(lambda r: rate_of(r, 'loki_distributor_lines_received_total', 'loki-')), bytes_s=f(lambda r: rate_of(r, 'loki_distributor_bytes_received_total', 'loki-')), read_s=f(lambda r: rate_of(r, 'promtail_read_lines_total', 'promtail-')), discarded_s={d: f(lambda r: rate_of(r, d, 'loki-' if d.startswith('loki') else 'promtail-')) for d in dis},
            loki_cpu=f(lambda r: top(r, app('loki-', 'plg-stack'), 'cpu')), loki_mem=f(lambda r: top(r, app('loki-', 'plg-stack'), 'mem')), promtail_cpu=f(lambda r: top(r, app('promtail-', 'plg-stack'), 'cpu')), promtail_mem=f(lambda r: top(r, app('promtail-', 'plg-stack'), 'mem')), promtail_os_cpu=f(lambda r: top(r, app('promtail-', 'plg-stack', c='ctx-openstack'), 'cpu')), newest_age={cl: f(lambda r: age(r, cl)) for cl in ('aws', 'openstack')}))
    Y = rows('E2/yc9.jsonl'); (EV/'K1').mkdir(exist_ok=True); yc9 = {d: {p: [r.get(p) for r in Y if r['detection'] == d] for p in ('p50','p95','p99','n','failed_rate')} for d in ('on','off')}
    yc9['chenh'] = {p: [round(a[p]-b[p], 3) for n in (1,2,3) for a in Y for b in Y if a['pair'] == b['pair'] == n and a['detection'] == 'on' and b['detection'] == 'off'] for p in ('p50','p95','p99')} if Y else {}
    json.dump(dict(tai=T, yc9=yc9, ghi_chu='newest_age cua OpenStack khong phai do tre: duong duoc thu (/) khong toi OpenStack, dong moi nhat la kiem tra song dinh ky khoang 30 giay mot lan'), open(EV/'K1/summary.json', 'w'), indent=1, ensure_ascii=False); [print(t) for t in T]; print(json.dumps(yc9))
def k3():
    R = rows('K3/levels.jsonl'); x = [r['concurrency'] for r in R]; fig, ax = plt.subplots(2, 1, figsize=(6.3, 5), sharex=True)
    for i, (k, l) in enumerate((('p50', 'Trung vị'), ('p95', 'p95'), ('max', 'Lớn nhất'))): ax[0].plot(x, [r[k] for r in R], LS[i], marker=M[i], color=C[i], mec='white', mew=1, label=l)
    ax[0].set_ylabel('Giây'); ax[0].set_ylim(bottom=0); num(ax[0]); leg(ax[0]); ax[0].set_title('Thời gian xử lý một cảnh báo')
    other = {r['concurrency']: sum(1 for i in {w['id'] for w in map(json.loads, open(E/'runs-raw/watch.jsonl')) if w['kind'] == 'mail' and r['start']-2 <= iso(w['created'][:19]+'Z') <= r['end']+44 and 'K3 do tai' not in w['subject']}) for r in R}      # mails of other rules in the same span
    f = lambda r, what, conv: (lambda v: round(max(v), 4) if v else None)([conv(s[what]) for s in SAMP if s['kind'] == 'top' and s['c'] == 'ctx-aws' and s['pod'].startswith('incident-analyzer') and r['start']+5 <= iso(s['at']) <= r['end']+30])
    S = [dict(dong_thoi=r['concurrency'], gui=r['sent'], xu_ly=r['processed'], goi_bang_chung=int(r['bundles']), thu=r['mails']-other[r['concurrency']], thu_cua_luat_khac=other[r['concurrency']], mat=r['lost'], loi=len(r['errors']), giay_tong=r['wall_s'], canh_bao_moi_giay=round(r['processed']/r['wall_s'], 2), p50=r['p50'], p95=r['p95'], max=r['max'], cpu_cao_nhat=f(r, 'cpu', CPU), bo_nho_mib=f(r, 'mem', MEM)) for r in R]
    json.dump(S, open(EV/'K3/summary.json', 'w'), indent=1, ensure_ascii=False); [print(s) for s in S]; full = all(s['goi_bang_chung'] == s['thu'] == s['gui'] and not s['mat'] for s in S)
    ax[1].plot(x, [s['canh_bao_moi_giay'] for s in S], LS[0], marker=M[0], color=C[0], mec='white', mew=1); ax[1].set_ylim(bottom=0); num(ax[1]); ax[1].set_ylabel('Cảnh báo/giây'); ax[1].set_title('Số cảnh báo xử lý xong mỗi giây'); xr(ax[1], x)
    ax[1].set_xlabel('Số cảnh báo gửi đồng thời, mỗi mức 100 cảnh báo' + ('\nMọi mức: đủ 100 gói bằng chứng và 100 thư, không mất cảnh báo nào' if full else '')); out(fig, 'kb4-chiutai-canhbao')
def g2():
    R = list(csv.DictReader(open(EV/'G1-sau/rounds.csv'))); I = [i for i in ('D1','D2','D3','D4','D5a','D5b','D6') if any(r['item'] == i for r in R)]; N = dict(D1='D1 Không chứng chỉ', D2='D2 Chứng chỉ hết hạn', D3='D3 Thiết bị không đạt', D4='D4 Chưa OTP', D5a='D5a Di chuyển ngang (mạng)', D5b='D5b Di chuyển ngang (OPA)', D6='D6 Vượt quyền (BFLA)')
    fig, ax = plt.subplots(figsize=(6.3, 3.9)); S = {}
    for j, i in enumerate(I):
        X = [r for r in R if r['item'] == i]; v = lambda k: [float(r[k]) for r in X if r[k]]
        for c, (k, l) in enumerate((('s_rule', 'Luật kích hoạt'), ('s_mail', 'Thư bằng chứng tới'))):
            y = v(k); S.setdefault(i, dict(rounds=len(X)))[k] = dict(n=len(y), median=round(st.median(y), 1), p95=round(q(y, .95), 1), max=max(y)) if y else None; h = j + (.17 if c else -.17)
            ax.plot(y, [h]*len(y), M[c], color=C[c], alpha=.35, ms=4.5, mew=0); 
            if y: ax.plot([st.median(y)]*2, [h-.14, h+.14], color=C[c], lw=3, label=l if j == 0 else None)
            if y and c: ax.annotate(f'{vn(st.median(y), 0)} s (n = {len(y)})', (max(y), h), xytext=(7, 0), textcoords='offset points', va='center', fontsize=8)
    ax.set_yticks(range(len(I))); ax.set_yticklabels([N[i] for i in I]); ax.invert_yaxis(); ax.grid(axis='y', visible=False); ax.set_xlim(left=0); ax.margins(x=.16); num(ax, y=False, x=True); ax.set_xlabel('Giây kể từ yêu cầu trái phép đầu tiên (chấm: từng đợt; vạch: trung vị)'); ax.legend(loc='upper center', bbox_to_anchor=(.4, -.17), ncol=2); out(fig, 'kb4-thoigian')
    (EV/'G2').mkdir(exist_ok=True); json.dump(S, open(EV/'G2/summary.json', 'w'), indent=1); print(json.dumps(S))
def f4():
    D = json.load(open(EV/'F4/k8s-doichieu.json')); G = ['tự nhiên', 'bước ở mục 4', 'chưa rõ']; N = ['Thay đổi tự nhiên của Kubernetes\n(pod, Job, EndpointSlice…)', 'Các bước sửa hệ thống\n(đã ghi trong THAYDOI.md)', 'Chưa rõ nguyên nhân', 'Do incident-analyzer']; cnt = lambda c, g: sum(d['so'] for d in D['dem'] if d['cum'] == c and d['loai'] == g)
    fig, ax = plt.subplots(figsize=(6.3, 3.1))
    for i, (c, l) in enumerate((('aws', 'Cụm AWS'), ('openstack', 'Cụm OpenStack'))):
        v = [cnt(c, g) for g in G] + [0 if not D['do_incident_analyzer'] else None]; y = [j+(i-.5)*.36 for j in range(4)]; ax.barh(y, v, .32, color=C[i], hatch=['', '///'][i], edgecolor='white', lw=0, label=l)
        for a, b in zip(v, y): ax.annotate(vn(a), (a, b), xytext=(4, 0), textcoords='offset points', va='center', fontsize=8)
    ax.set_yticks(range(4)); ax.set_yticklabels(N, fontsize=8.5); ax.invert_yaxis(); ax.grid(axis='y', visible=False); ax.margins(x=.1); ax.legend(loc='lower right'); num(ax, y=False, x=True); d = lambda t: f'{t[11:16]} UTC {t[8:10]}/{t[5:7]}'
    ax.set_xlabel(f"Số đối tượng thêm, mất hoặc đổi nội dung\ntừ {d(D['truoc'])} đến {d(D['sau'])}", fontsize=8.5); out(fig, 'kb4-k8s-doichieu')
if __name__ == '__main__':
    for n in sys.argv[1:] or ('e2_log','e2','e3','e1','e4','k1','k3','g2'): globals()[n]()
