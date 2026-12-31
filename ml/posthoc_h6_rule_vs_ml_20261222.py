# EXPLORATORY 22/12/2026, post-hoc on H6 (test already seen). Fair comparison of the ways to combine the history rule and ML:
# every model gets the rule's own signal (new_obj_popularity); no response size, no response time; thresholds from out-of-fold
# scores on H5-era development data (H5, H5b, H6 < S+12h), never from test.
# Scenarios on the H6 test (SIMULATED by adding log rows): base; mechanic = a staff account legitimately opening customers' reports;
# share = a user legitimately opening a report another user shared; repeat = the attacker had already opened the object earlier.
# Run from repo root:  <file> build <dir> <scenario>   (4 in parallel, cached)   then   <file> train <dir> <seed> <plain|mech> <XGBoost|ExtraTrees>
# Speed: fits use 1/4 of the benign windows WITHOUT a new object, weighted x4 (same for every configuration); scoring uses all windows.
import sys, warnings, contextlib, io; warnings.filterwarnings('ignore'); sys.dont_write_bytecode = True
sys.path[:0] = ['train', 'ml']
from pathlib import Path
import numpy as np, pandas as pd
from sklearn.ensemble import ExtraTreesClassifier
from sklearn.model_selection import GroupKFold
from xgboost import XGBClassifier
import h6, train as T, uop_v8 as u, authz_rule as Z
STAGE, DIR, ARG = sys.argv[1], Path(sys.argv[2]), sys.argv[3:]
import pickle
C = Path('results/campaign-h6-20261216T1506Z').resolve(); S = h6.plan_start(C); B = h6.HERE/'clean/build'
orig_load = u.load_all; H = 3600; TEST = S + 14*H
state = {}

def row(i, user, ts, obj, verdict):
    path = f'/workshop/api/mechanic/mechanic_report?report_id={obj}'
    o = dict(rid=f'sim-{i}', src='sim', ts=ts, kind='report', obj=str(obj), verdict=verdict, pdp_deny=False, bytes=357., code=200, user=user)
    return o, dict(req_id=f'sim-{i}', user=user, ts=ts, method='GET', path=path, code='200', bytes=357., rt=50., src='sim')

def inject(obj, http, scen):
    rng = np.random.default_rng(1); O, Q, grants = [], [], set(); n = 0
    own = obj[(obj.kind == 'report') & (obj.verdict == 'owner') & obj.user.notna()].sort_values('ts').drop_duplicates('obj')
    if scen in ('mechanic', 'share'):
        t, end = obj.ts.min() + 300, obj.ts.max(); done = set(); users = sorted(own.user.unique())
        while t < end:
            seen = own[own.ts < t]
            if scen == 'mechanic':      # same rhythm as tests/campaign_hardbenign_h7.py: list, then 1-3 unseen reports
                pool = [x for x in seen.obj.values[-60:] if x not in done]; who = 'merchant01'
                for p, dt in (('/identity/api/v2/user/dashboard', -4), ('/workshop/api/mechanic/', -2)):
                    n += 1; Q.append(dict(req_id=f'sim-{n}', user=who, ts=t+dt, method='GET', path=p, code='200', bytes=900., rt=50., src='sim'))
                k = min(len(pool), int(rng.integers(1, 4)))
            else:                       # about 24 shares per day over the 12 users; the receiver opens it 1-3 times
                who = str(rng.choice(users)); pool = [x for x, y in zip(seen.obj.values[-60:], seen.user.values[-60:]) if y != who and x not in done]
                k = min(len(pool), 1)
            tt = t
            for x in (rng.choice(pool, k, replace=False) if k else []):
                done.add(x); grants.add((x, who))
                for _ in range(1 if scen == 'mechanic' else int(rng.integers(1, 4))):
                    n += 1; a, b = row(n, who, tt, x, 'foreign'); O.append(a); Q.append(b); tt += rng.uniform(5, 25)
            t += rng.uniform(300, 700) if scen == 'mechanic' else rng.exponential(3600)
    if scen == 'repeat':                # attacker already opened every attacked object, before the evaluated period
        lab = u.request_labels()[0]; att = obj[obj.rid.map(lambda r: lab.get(r, (None,))[0]) == 'attack']
        for r in att[att.ts >= TEST].drop_duplicates(['user', 'obj']).itertuples():
            n += 1; a, b = row(n, r.user, S - 1800, r.obj, 'foreign'); a['kind'] = r.kind
            if r.kind == 'vehicle': b['path'] = f'/identity/api/v2/vehicle/{r.obj}/location'
            O.append(a); Q.append(b)
    if O: obj = pd.concat([obj, pd.DataFrame(O)]).sort_values('ts').reset_index(drop=True)
    if Q: http = pd.concat([http, pd.DataFrame(Q)]).sort_values('ts').reset_index(drop=True)
    return obj, http, grants

def make(scen):
    def load(until=None):
        o, q = orig_load(until); o, q, g = inject(o, q, scen); state[scen] = (o, g); return o, q
    u.load_all = load
    wd, first = h6.camp_windows(C, 'H6', S, B); u.load_all = orig_load
    wd['split'] = np.select([first < S+4*H, first < S+12*H, first < TEST], ['dev', 'dev', 'unused'], 'test')
    o, _ = state[scen]; sim = o[(o.src == 'sim') & o.user.notna()]
    by = {k: np.sort(g.ts.values) for k, g in sim.groupby('user')}
    wd['sim'] = [bool(len(by.get(r.user, ())) and np.searchsorted(by[r.user], r.t0+300) > np.searchsorted(by[r.user], r.t0)) for r in wd.itertuples()]
    return wd

SC = ('base', 'mechanic', 'share', 'repeat')
if STAGE == 'build':
    w = make(ARG[0]); pickle.dump((w, state[ARG[0]]), open(DIR/f'{ARG[0]}.pkl', 'wb')); sys.exit()
W = {}
for s in SC: W[s], state[s] = pickle.load(open(DIR/f'{s}.pkl', 'rb'))
seed0, dev0, model0 = int(ARG[0]), ARG[1], ARG[2]; OUTCSV = DIR/f'res-{seed0}-{dev0}-{model0}.csv'
with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
F16 = [f for f in feats if f not in ('resp_bytes_sum', 'A_bytes_sum', 'A_bytes_max', 'A_rt_p95')]; F17 = F16 + ['new_obj_popularity']
print('features', len(F16), len(F17), F17)
TE = {s: h6.Part(W[s][W[s].split == 'test']) for s in SC}
cols = [c for c in old.columns if c in W['base'].columns and c != 'split']
def dev_of(s): return pd.concat([old[cols], W[s].loc[W[s].split == 'dev', cols]]).reset_index(drop=True)
DEV = {'plain': dev_of('base'), 'mech': dev_of('mechanic')}
for s in SC:
    p = TE[s]; m = p.d.sim.values & (p.d.y.values == 0)
    print(f'{s}: rule {p.judge(p.rule)["caught"]}/{p.judge(p.rule)["units"]} @ {p.judge(p.rule)["alerts_day"]:.1f}/day; days {p.days:.2f}; injected benign windows {int(m.sum())}')

def decisions(s, miss, seed, use_grants):
    o, g = state[s]; o = o[o.user.notna()].sort_values('ts'); keys = np.unique(o.obj.values.astype(str))
    hid = set(np.random.default_rng(seed).choice(keys, int(miss*len(keys)), replace=False)); g = g if use_grants else frozenset()
    dec = [Z.decide(r.user, r.obj, None if r.obj in hid else r.verdict, g) for r in o.itertuples()]
    by = {k: (x.ts.values, x.dec.values) for k, x in o.assign(dec=dec).groupby('user')}; out = []
    for r in TE[s].d.itertuples():
        ts, dv = by[r.user]; i, j = np.searchsorted(ts, [r.t0, r.t0+300]); out.append(Z.window(dv[i:j]))
    out = np.array(out); return out == Z.ALERT, out == Z.UNKNOWN

def persist(p, f, k): return p.apply(f, k, 'ML alone')
MODES = {'ML alone (no popularity)': (F16, 'all', lambda p, f: f), 'ML alone': (F17, 'all', lambda p, f: f),
         'rule OR ML on everything': (F17, 'all', lambda p, f: p.rule | f),
         'rule, ML only on rest': (F17, 'all', lambda p, f: p.rule | (p.new & ~p.rule & f)),
         'rule, specialist on rest': (F17, 'gap', lambda p, f: p.rule | (p.new & ~p.rule & f))}
def fit(name, X, y, new, seed):
    w = (y == 0).sum()/max(1, y.sum()); easy = (y == 0) & ~new
    keep = ~easy | (np.random.default_rng(seed).random(len(y)) < .25); X, y, new, c = X[keep], y[keep], new[keep], np.where(easy, 4., 1.)[keep]
    if name == 'XGBoost':
        return XGBClassifier(max_depth=4, n_estimators=400, learning_rate=.05, subsample=.8, colsample_bytree=.8, scale_pos_weight=w**.5, n_jobs=1, random_state=seed).fit(X, y, sample_weight=c)
    sw = np.where(y == 1, w**.5*5, np.where(new, 10., 1.))*c          # same weighting as train/pure_ml.py
    return ExtraTreesClassifier(n_estimators=200, min_samples_leaf=5, max_features=.6, n_jobs=1, random_state=seed).fit(X, y, sample_weight=sw)
Q = (.5, .8, .9, .95, .98, .99, .995, .998, .999, .9995, .9998, .9999)
gap = lambda d: ((d.new_user_object_pair_count > 0) & ~(d.new_obj_popularity >= 1)).values
res = []
def add(**k): res.append(k); pd.DataFrame(res).to_csv(OUTCSV, index=False)
for seed in (seed0,):
    if seed == 0 and dev0 == 'plain' and model0 == 'XGBoost':
        for s in SC:
            for nm, fl in (('rule alone', TE[s].rule),):
                r = TE[s].judge(fl); add(seed=0, dev='-', model='-', mode=nm, budget=0, scen=s, caught=r['caught'], units=r['units'], fa=r['alerts_day'], sim_fa=0)
    for devname in (dev0,):
        D = DEV[devname]; era = D.camp.isin(['H5', 'H5b', 'H6']).values; ep = h6.Part(D[era]); y = D.y.values
        for name in (model0,):
            cache = {}
            for mode, (F, scope, comb) in MODES.items():
                if (len(F), scope) not in cache:
                    use = gap(D) if scope == 'gap' else np.ones(len(D), bool); X = D[F].values.astype(float); new = (D.new_user_object_pair_count > 0).values
                    oof = np.full(len(D), -1.)
                    for a, b in GroupKFold(5).split(X, y, D.block):
                        a = a[use[a]]; oof[b] = fit(name, X[a], y[a], new[a], seed).predict_proba(X[b])[:, 1]
                    m = fit(name, X[use], y[use], new[use], seed)
                    cache[len(F), scope] = (oof[era], {s: m.predict_proba(TE[s].d[F].values.astype(float))[:, 1] for s in SC}, use[era])
                oo, st, ue = cache[len(F), scope]; ben = (ep.d.y.values == 0) & ue
                for budget in (1., 5.):
                    best = None
                    for q in Q:
                        thr = float(np.quantile(oo[ben], q))
                        for k in (1, 2):
                            r = ep.judge(comb(ep, persist(ep, oo > thr, k))); key = (r['alerts_day'] <= budget, r['caught'], round(r['f1'], 4), -r['alerts_day'])
                            if best is None or key > best[0]: best = (key, thr, k)
                    _, thr, k = best
                    for s in SC:
                        p = TE[s]; f = persist(p, st[s] > thr, k); fl = comb(p, f); r = p.judge(fl)
                        add(seed=seed, dev=devname, model=name, mode=mode, budget=budget, scen=s, caught=r['caught'], units=r['units'], fa=r['alerts_day'],
                            sim_fa=p.judge(fl & p.d.sim.values)['alerts_day'])
                        if mode == 'ML alone' and budget == 5. and devname == 'plain':       # authorization rule in front of the same ML
                            for miss in (0, .25, .5, 1.):
                                al, un = decisions(s, miss, seed, True)
                                for nm, g2 in (('authz rule only', al), ('authz rule, ML on unknown', al | (un & f)), ('authz rule OR ML on everything', al | f)):
                                    r = p.judge(g2); add(seed=seed, dev=devname, model=name, mode=f'{nm} | hidden {miss}', budget=budget, scen=s, caught=r['caught'], units=r['units'], fa=r['alerts_day'], sim_fa=0)
        print('done seed', seed, devname, flush=True)
print('ALLDONE')
