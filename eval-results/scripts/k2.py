"""K2: time to score windows. One benign hour of H7 (real log), users replicated under new names; feature and predict time measured apart. usage: k2.py"""
import sys, os, json, time, tempfile, platform, statistics as st
from pathlib import Path
os.environ['OMP_NUM_THREADS'] = '1'; sys.dont_write_bytecode = True
R = Path(__file__).resolve().parents[2]; sys.path[:0] = [str(R/'ml'), str(R/'tests'), str(R/'train')]
import joblib, numpy as np, pandas as pd, uop_v8 as u, h5_v1 as h, shadow as sh
O = R/'eval-results/evidence/K2'; O.mkdir(parents=True, exist_ok=True); B = joblib.load(R/'train/final-xgb-20261223/model.joblib'); B['model'].set_params(n_jobs=1); u.OUT = Path(tempfile.mkdtemp(prefix='ev-k2-', dir='/dev/shm'))
P = sorted((R/'results/campaign-h7-20261222T0133Z/gaps').glob('20261222T1[12]*')); obj, http = pd.DataFrame(columns=sh.OBJ_COLS), pd.DataFrame(columns=sh.HTTP_COLS); t0 = time.time()
for n, d in enumerate(P): o, x = u.extract_source(f'{n}', d); obj, http = sh.merge(obj, o, 'rid'), sh.merge(http, x, 'req_id')
parse = time.time()-t0; T1 = 1797942000.0; T0 = T1-3600-300       # 22/12 11:20-12:20 UTC, no attack
obj, http = [x[(x.ts >= T0) & (x.ts < T1) & x.user.notna()].reset_index(drop=True) for x in (obj, http)]; base = sorted(set(obj.user)); rows = []
for n in (12, 50, 100, 500, 1000):
    for rep in (1, 2, 3):
        oo, hh, k = [], [], 0
        while k*len(base) < n:
            us = base[:n-k*len(base)]; o, x = obj[obj.user.isin(us)].copy(), http[http.user.isin(us)].copy()
            if k: o['user'] += f'_{k}'; o['obj'] = o.obj.astype(str) + f'_{k}'; o['rid'] += f'_{k}'; x['user'] += f'_{k}'; x['req_id'] += f'_{k}'
            oo.append(o); hh.append(x); k += 1
        o, x = pd.concat(oo).sort_values('ts').reset_index(drop=True), pd.concat(hh).sort_values('ts').reset_index(drop=True)
        t = time.perf_counter(); df = sh.history_columns(o); wd = h.add_popularity(df, u.uop_windows(df)); wd = wd.merge(u.a_features(x, wd), on=['user','win'], how='left'); wd[u.A] = wd[u.A].fillna(0.0); a = time.perf_counter(); X = wd[B['features']].values.astype(float); B['model'].predict_proba(X); b = time.perf_counter()
        r = dict(users=n, rep=rep, requests=len(x), windows=len(wd), feature_s=round(a-t, 3), predict_s=round(b-a, 4), ms_per_window=round(1000*(b-t)/len(wd), 3), predict_ms_per_window=round(1000*(b-a)/len(wd), 4), windows_per_s=round(len(wd)/(b-t), 1)); r['max_users_1_window_per_min'] = int(r['windows_per_s']*60); rows.append(r); print(r, flush=True)
one = []; X1 = X[:1]
for _ in range(500): t = time.perf_counter(); B['model'].predict_proba(X1); one.append(1000*(time.perf_counter()-t))
cpu = next(l.split(':')[1].strip() for l in open('/proc/cpuinfo') if 'model name' in l); res = dict(machine=dict(cpu=cpu, vcpu=os.cpu_count(), threads_used=1, note='admin host (also the hypervisor of the OpenStack VMs), outside both K3s clusters', python=platform.python_version()), parse_log_s=round(parse, 1), pieces=len(P), rows=rows, predict_single_window_ms=dict(p50=round(st.median(one), 3), p95=round(sorted(one)[474], 3)))
(O/'k2.json').write_text(json.dumps(res, indent=1)); print(json.dumps({k: v for k, v in res.items() if k != 'rows'})); import shutil; shutil.rmtree(u.OUT)
