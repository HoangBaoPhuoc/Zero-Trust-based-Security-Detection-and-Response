#!/usr/bin/env python3
"""H7 confirmation (written 22/12/2026 before the H7 test phase). Only really collected logs: nothing injected, nothing masked.
  python train/h7.py check            # pipeline check, H6 in the role of H7; writes train/h7-check
  python train/h7.py freeze <dir>     # after S+8h, before the test (S+10h): fit on every earlier campaign + H7 before S+8h, save model + sha256
  python train/h7.py score  <dir>     # once, after the export is complete: windows from S+10h
One XGBoost and one threshold (out-of-fold, <= 5 false alerts/day) shared by all configurations, so only the wiring differs:
  A authorization rule + ML on unknown (PRIMARY) | B ML alone | C history rule + ML | D authorization rule | E history rule
Authorization rule: owner, or crapi-mechanic staff reading a mechanic report -> skip; known other owner -> alert; unknown -> ML.
CLAIM: A catches >= 90% of the test units with <= 5 false alerts/day, and B or C is worse on units caught or on false alerts while better on neither.
Added 22/12 before the freeze: F = ML alone without obj_req_ratio (the attack script re-reads one object, a possible shortcut), own threshold; does not enter the claim.
ALWAYS REPORTED next to the claim: what ML adds to the authorization rule (A minus D). On H6 that was 0 units (both 86/86 @ 0).
No response size and no response time among the features (both identify the attack client, not the behaviour)."""
import contextlib, hashlib, io, json, sys, time
sys.dont_write_bytecode = True
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.model_selection import GroupKFold
from xgboost import XGBClassifier
import h6, train as T, uop_v8 as u, authz_rule as Z
R = h6.HERE.parent; H = 3600; H6DIR = R/'results/campaign-h6-20261216T1506Z'; STAFF = {'merchant01'}
DROP = ('resp_bytes_sum', 'A_bytes_sum', 'A_bytes_max', 'A_rt_p95')

def model(y): return XGBClassifier(max_depth=4, n_estimators=400, learning_rate=.05, subsample=.8, colsample_bytree=.8, n_jobs=2, random_state=0,
                                   scale_pos_weight=((y == 0).sum()/max(1, y.sum()))**.5)

def windows(d, camp, out): return h6.camp_windows(Path(d).resolve(), camp, h6.plan_start(d), out)

def freeze(d, camp, out, extra):
    S = h6.plan_start(d); wd, first = windows(d, camp, out/'build'); wd = wd[first < S + 8*H]
    with contextlib.redirect_stdout(io.StringIO()): old, feats = T.load()
    F = [c for c in feats if c not in DROP] + ['new_obj_popularity']; cols = [c for c in old.columns if c in wd.columns and c != 'split']
    D = pd.concat([x[cols] for x in [old, *extra, wd]]).reset_index(drop=True)
    print(D.groupby(['camp', 'y']).size().unstack().fillna(0).astype(int).to_string(), flush=True)
    sets = {'main': F, 'noratio': [c for c in F if c != 'obj_req_ratio']}
    res = joblib.Parallel(n_jobs=2)(joblib.delayed(tune)(D, f) for f in sets.values())
    for n, m in zip(sets, res): print(n, 'out-of-fold:', m.pop('oof'), 'k', m['k'])
    joblib.dump(dict(zip(sets, res)), out/'model.joblib', compress=3)

def tune(D, F):
    X, y = D[F].values.astype(float), D.y.values; oof = np.zeros(len(D))
    for a, b in GroupKFold(5).split(X, y, D.block): oof[b] = model(y[a]).fit(X[a], y[a]).predict_proba(X[b])[:, 1]
    era = D.camp.isin(['H5', 'H5b', 'H6', 'H7']).values; p = h6.Part(D[era]); s = oof[era]; best = None
    for q in (.99, .995, .998, .999, .9995, .9998, .9999):
        thr = float(np.quantile(s[p.d.y.values == 0], q))
        for k in (1, 2):
            r = p.judge(p.apply(s > thr, k, 'ML alone')); key = (r['alerts_day'] <= 5, r['caught'], round(r['f1'], 4), -r['alerts_day'])
            if best is None or key > best[0]: best = (key, thr, k, r)
    return dict(model=model(y).fit(X, y), features=F, thr=best[1], k=best[2], oof=f"{best[3]['caught']}/{best[3]['units']} @ {best[3]['alerts_day']:.2f}")

def wilson(k, n):
    c, h = (k/n + 1.9208/n)/(1 + 3.8416/n), 1.96*(k/n*(1 - k/n)/n + .9604/n**2)**.5/(1 + 3.8416/n); return f'{100*(c-h):.0f}-{100*(c+h):.0f}%'

def files(out): return [out/'model.joblib', R/'train/h7.py', R/'train/h6.py', R/'train/train.py', R/'ml/authz_rule.py', R/'ml/uop_v8.py', R/'ml/h5_v1.py', R/'ml/features_v2.py']
def shas(out): return {str(p.relative_to(R)): hashlib.sha256(p.read_bytes()).hexdigest() for p in files(out)}

def score(d, camp, out):
    S = h6.plan_start(d); wd, first = windows(d, camp, out/'build'); p = h6.Part(wd[first >= S + 10*H]); B = joblib.load(out/'model.joblib')
    ml, ml2 = [p.apply(b['model'].predict_proba(p.d[b['features']].values.astype(float))[:, 1] > b['thr'], b['k'], 'ML alone') for b in (B['main'], B['noratio'])]
    o = u.load_all(None)[0]; o = o[o.user.notna()].sort_values('ts')
    dec = [Z.ALLOW if r.user in STAFF and r.kind == 'report' else Z.decide(r.user, r.obj, r.verdict) for r in o.itertuples()]
    by = {k: (g.ts.values, g.dec.values) for k, g in o.assign(dec=dec).groupby('user')}; w = []
    for r in p.d.itertuples():
        ts, v = by[r.user]; i, j = np.searchsorted(ts, [r.t0, r.t0 + 300]); w.append(Z.window(v[i:j]))
    w = np.array(w); al, un = w == Z.ALERT, w == Z.UNKNOWN; y = p.d.y.values == 1
    print(f'test {p.days*24:.1f} h; windows alert {al.sum()} unknown {un.sum()} skipped {(w == Z.ALLOW).sum()}; attack windows skipped {((w == Z.ALLOW) & y).sum()}, unknown {(un & y).sum()}; attack units with an unknown window {p.d.unit[un & y].nunique()}')
    rows = []
    for n, f in (('A authz rule + ML on unknown', al | (un & ml)), ('B ML alone', ml), ('C history rule + ML', p.rule | (p.new & ml)), ('D authz rule', al), ('E history rule', p.rule), ('F ML alone, no repeat-read feature', ml2)):
        r = p.judge(f); e = dict(config=n, caught=r['caught'], units=r['units'], ci95=wilson(r['caught'], r['units']), false_alerts_day=round(r['alerts_day'], 2), window_precision=round(r['precision'], 3), window_recall=round(r['recall'], 3))
        for c, g in p.d[y].assign(f=f[y]).groupby('cls'): t = g.groupby('unit').f.any(); e[c] = f'{int(t.sum())}/{len(t)}'
        for c in sorted(p.d.cls[~y].unique()): e['FP ' + c] = int((f & (p.d.cls == c).values).sum())
        rows.append(e)
    t = pd.DataFrame(rows); t.to_csv(out/'test.csv', index=False); print(t.T.to_string())
    a, others = t.iloc[0], [t.iloc[1], t.iloc[2]]
    worse = [(x.caught < a.caught or x.false_alerts_day > a.false_alerts_day) and x.caught <= a.caught and x.false_alerts_day >= a.false_alerts_day for x in others]
    msg = f'CLAIM: {bool(a.caught >= .9*a.units and a.false_alerts_day <= 5 and any(worse))} (B worse: {worse[0]}, C worse: {worse[1]})'
    d = t.iloc[3]; msg += f'\nML adds to the authorization rule: {int(a.caught - d.caught)} units, {a.false_alerts_day - d.false_alerts_day:+.2f} false alerts/day'
    (out/'CLAIM.txt').write_text(msg + '\n'); print(msg)

if __name__ == '__main__':
    t0 = time.time(); mode = sys.argv[1]; out = R/('train/h7-check' if mode == 'check' else 'train/h7'); (out/'build').mkdir(parents=True, exist_ok=True)
    if mode == 'check':
        import shutil; shutil.copytree(R/'train/clean/build/cache', out/'build/cache', dirs_exist_ok=True)
        freeze(H6DIR, 'H6', out, []); score(H6DIR, 'H6', out)
    elif mode == 'freeze':
        assert not (out/'FROZEN.sha256').exists(), 'already frozen'
        S = h6.plan_start(sys.argv[2]); assert time.time() < S + 10*H, 'too late: the test phase has started'
        h6wd, _ = h6.camp_windows(H6DIR.resolve(), 'H6', h6.plan_start(H6DIR), R/'train/clean/build'); freeze(sys.argv[2], 'H7', out, [h6wd])
        assert time.time() < S + 10*H, 'too late'; (out/'FROZEN.sha256').write_text(json.dumps(shas(out), indent=1)); print('FROZEN', time.strftime('%FT%TZ', time.gmtime()))
    else:
        assert not (out/'test.csv').exists(), 'already scored'; assert json.loads((out/'FROZEN.sha256').read_text()) == shas(out), 'frozen files changed'
        score(sys.argv[2], 'H7', out)
    print(f'{time.time()-t0:.0f}s')
