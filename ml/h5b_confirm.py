#!/usr/bin/env python3
"""H5b confirmatory test, written 13/12/2026 BEFORE any H5b window existed. Question: does ML add to the rule when the
attacking account keeps its normal traffic?
  rule            new object AND another user touched it before
  PRIMARY         rule OR (RandomForest on `base` > 99.9th pct of OOF benign, only on windows with a new object nobody
                  else touched); fit on H5 train+val ONLY (same model as found post-hoc in h5_explore.py)
  secondary       XGBoost base d2 alone (H5 primary, fit H5 train+val); hybrid refit on H5 train+val + H5b train
  reference       foreign rule (verdicts present)
  CLAIM (fixed)   "ML is useful" iff PRIMARY catches >= 2 more of the 20 test units than the rule alone AND raises
                  <= 5 false alerts/day. Scored once. Reported either way.
  VALIDITY        attacker non-attack requests/min during units >= half of the rate 1-2 h before, else the round does
                  not answer the question.
usage: python ml/h5b_confirm.py --campaign results/campaign-h5b-...   (--check-on-old: pipeline check on H5 itself)"""
import argparse, hashlib, json, sys, time
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import h5_v1 as h, uop_v8 as u
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import GroupKFold
from xgboost import XGBClassifier

OLD = u.REPO / 'results/campaign-h5-20261211T0642Z'
p = argparse.ArgumentParser()
p.add_argument('--campaign'); p.add_argument('--check-on-old', action='store_true')
a = p.parse_args()
OUT = u.REPO / ('results/h5b-check' if a.check_on_old else 'results/h5b-confirm')
if (OUT / 'DONE').exists() and not a.check_on_old:
    sys.exit('already scored')

keep = {}
af = u.a_features
def a_features(http, wd):
    keep['http'] = http
    return af(http, wd)
u.a_features = a_features
h.setup(OLD, OUT / 'old')
old = u.build(final=True)[0]
fit_old = old[old.part.isin(['train', 'val'])].reset_index(drop=True)
if a.check_on_old:
    new, ut, train_new, te = old, None, old.iloc[:0], old[old.part == 'test'].reset_index(drop=True)
else:
    u.CAMPAIGN, u.OUT = Path(a.campaign).resolve(), OUT / 'new'
    u.OUT.mkdir(parents=True, exist_ok=True)
    start = json.loads((u.CAMPAIGN / 'attacks-supp/plan.json').read_text())['start']
    b = dict(T_EVAL=start, T_VAL=start + 6 * 3600, T_TEST=start + 6 * 3600)
    u.boundaries = lambda: b
    new, meta, ut = u.build(final=True)
    train_new = new[new.part == 'train']
    te = new[new.part == 'test'].reset_index(drop=True)

rule = lambda d: ((d.new_user_object_pair_count > 0) & (d.new_obj_popularity >= 1)).values
gate = lambda d: (d.new_user_object_pair_count > 0).values & ~rule(d)
cols = h.SETS['base']

def model(fit, make):
    X, y = fit[cols].values.astype(float), fit.y.values
    oof = np.zeros(len(fit))
    for i, j in GroupKFold(5).split(X, y, (fit.t0 // 7200).astype(int)):
        oof[j] = make(y[i]).fit(X[i], y[i]).predict_proba(X[j])[:, 1]
    m = make(y).fit(X, y)
    return m.predict_proba(te[cols].values.astype(float))[:, 1] > np.quantile(oof[y == 0], .999)

rf = lambda y: RandomForestClassifier(300, min_samples_leaf=5, class_weight='balanced', n_jobs=4, random_state=0)
xgb = lambda y: XGBClassifier(n_estimators=300, max_depth=2, learning_rate=.05, subsample=.8, colsample_bytree=.8,
                              scale_pos_weight=max(1.0, (y == 0).sum() / max(1, y.sum())), n_jobs=4, random_state=0)
flags = {'rule': rule(te), 'PRIMARY rule+RF': rule(te) | (gate(te) & model(fit_old, rf)),
         'XGBoost alone': model(fit_old, xgb), 'reference foreign rule': (te.pdp_foreign_any > 0).values}
if len(train_new):
    both = pd.concat([fit_old, train_new.assign(t0=train_new.t0)]).reset_index(drop=True)
    flags['rule+RF refit with H5b train'] = rule(te) | (gate(te) & model(both, rf))

rows = []
for name, f in flags.items():
    r = u.metrics(f.astype(float), te, .5)
    row = dict(detector=name, unit_recall=r['unit_recall'], units=r['units'], alerts_day=r['false_alerts_per_day'],
               recall=r['recall'], FPR=r['FPR'])
    for v in ('interleave', 'scan', 'slow'):
        d = te[te.cls == 'attack:' + v]
        row['units_' + v] = int(pd.Series(f[d.index]).groupby(d.unit.values).any().sum())
    rows.append(row)
res = pd.DataFrame(rows)
n = {r.detector: round(r.unit_recall * r.units) for r in res.itertuples()}
prim = res[res.detector == 'PRIMARY rule+RF'].iloc[0]
claim = bool(n['PRIMARY rule+RF'] - n['rule'] >= 2 and prim.alerts_day <= 5)

validity = None
if ut is not None:
    atk = {json.loads(l)['request_id'] for l in open(u.CAMPAIGN / 'attacks-supp/adapter/requests.jsonl')}
    http = keep['http']
    inside, before = [], []
    for r in ut[~ut.group.str.startswith('train')].itertuples():
        q = http[(http.user == r.actor) & ~http.req_id.isin(atk)]
        inside.append(q.ts.between(r.u_start, r.u_start + 900).sum() / 15)
        before.append(q.ts.between(r.u_start - 7200, r.u_start - 3600).sum() / 60)
    validity = dict(attacker_req_per_min_during=float(np.median(inside)), before=float(np.median(before)))
    validity['valid'] = validity['attacker_req_per_min_during'] >= .5 * validity['before']

OUT.mkdir(parents=True, exist_ok=True)
res.to_csv(OUT / 'results.csv', index=False)
sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
(OUT / 'summary.md').write_text(f'# H5b confirmatory\n\n{u.mdt(res.round(3), False)}\n\nML useful (declared): {claim}\n'
                                f'Validity: {validity}\ncode sha256 {sha}\n')
print((OUT / 'summary.md').read_text())
if not a.check_on_old:
    (OUT / 'DONE').write_text(time.strftime('%FT%TZ', time.gmtime()) + ' ' + sha + '\n')
