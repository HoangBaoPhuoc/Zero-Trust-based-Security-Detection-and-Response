#!/usr/bin/env python3
"""H5c confirmatory test, written 14/12/2026 BEFORE any H5c window existed (docs/KE-HOACH-H5C-2026-12-13.md, section 7).
Question: when the ownership evidence of the PDP has EXPIRED (BFF grant TTL 1800 s), does ML behind the rule detect BOLA with
far fewer false alerts than the rule that treats every `unknown` as suspicious?

Data    train = first 16 h of the plan (24 burst units); test = everything after (36 holdout units: 15 slow, 15 interleave,
        6 scan). MAIN subset = test attack windows of mechanic_report units (report older than the TTL => verdict `unknown`)
        plus ALL benign test windows. CONTROL subset = vehicle_location units (evidence mostly still present), reported apart.
Rules   foreign           pdp_foreign_any > 0
        foreign|unknown   pdp_foreign_any > 0 or pdp_unknown_count > 0                       (the noisy rule)
        *_rec             same with log-derived ownership recovery (reference only)
        gate              pdp_unknown_count > 0 and pdp_foreign_any == 0   (evidence missing: the rule is blind here)
ML      features h5_v1.SETS['base'] = A+UOP_noPDP (no PDP feature). Threshold = 99.9th percentile of out-of-fold benign scores
        (GroupKFold by 2-h blocks). Fit on H5c train windows only.
        PRIMARY   = foreign rule OR (gate AND XGBoost score > threshold)       XGBoost depth 2, 300 trees, lr .05
        secondary = same with LOF (unsupervised, fit on benign only, k=35, standardised); XGBoost refit with H5 train+val;
                    standalone XGBoost / LOF on all windows (no rule); recovered rules.
CLAIM (fixed, scored once; reported whether or not it holds) "ML is useful when evidence is missing" iff ALL of
        1. MAIN unit recall of PRIMARY >= 0.90
        2. PRIMARY false alerts per day (15-min per-user cooldown) <= 20
        3. `foreign|unknown` raises >= 5x the false alerts of PRIMARY (denominator at least 1 per day) and PRIMARY unit recall
           >= that rule's unit recall - 0.10 ("same recall")
        4. VALIDITY: >= 90% of MAIN attack windows are in the `unknown` state (pdp_unknown_count > 0, no foreign verdict) and the
           attacking accounts kept >= half of their normal request rate during units (as in H5b).
        Not fulfilled (including invalid) => the claim is False; numbers are reported all the same. No tuning after seeing test.
usage: python ml/h5c_confirm.py --campaign results/campaign-h5c-...   (--check-on-old: pipeline check on H5, no claim, no DONE)"""
import argparse, hashlib, json, sys, time
from pathlib import Path
import numpy as np, pandas as pd
sys.path.insert(0, str(Path(__file__).resolve().parent))
import h5_v1 as h, uop_v8 as u
from sklearn.ensemble import RandomForestClassifier  # noqa: F401  (kept for parity with h5b_confirm)
from sklearn.model_selection import GroupKFold
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler
from xgboost import XGBClassifier

OLD = u.REPO / 'results/campaign-h5-20261211T0642Z'
TRAIN_HOURS = 16
Q = .999
p = argparse.ArgumentParser()
p.add_argument('--campaign'); p.add_argument('--check-on-old', action='store_true')
a = p.parse_args()
OUT = u.REPO / ('results/h5c-check' if a.check_on_old else 'results/h5c-confirm')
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
    new, ut, train_new, te = old, None, old[old.part.isin(['train', 'val'])].reset_index(drop=True), old[old.part == 'test'].reset_index(drop=True)
else:
    u.CAMPAIGN, u.OUT = Path(a.campaign).resolve(), OUT / 'new'
    u.OUT.mkdir(parents=True, exist_ok=True)
    start = json.loads((u.CAMPAIGN / 'attacks-supp/plan.json').read_text())['start']
    b = dict(T_EVAL=start, T_VAL=start + TRAIN_HOURS * 3600, T_TEST=start + TRAIN_HOURS * 3600)
    u.boundaries = lambda: b
    new, meta, ut = u.build(final=True)
    train_new = new[new.part == 'train'].reset_index(drop=True)
    te = new[new.part == 'test'].reset_index(drop=True)
te = u.with_evidence(te)
for c in ('pdp_foreign_any_rec', 'pdp_unknown_count_rec'):
    if c not in te:
        te[c] = 0
cols = h.SETS['base']

fr = lambda d: (d.pdp_foreign_any > 0).values
fu = lambda d: ((d.pdp_foreign_any > 0) | (d.pdp_unknown_count > 0)).values
fr_rec = lambda d: (d.pdp_foreign_any_rec > 0).values
fu_rec = lambda d: ((d.pdp_foreign_any_rec > 0) | (d.pdp_unknown_count_rec > 0)).values
gate = lambda d: ((d.pdp_unknown_count > 0) & (d.pdp_foreign_any == 0)).values


def oof_split(fit):
    return GroupKFold(5).split(fit[cols].values, fit.y.values, (fit.t0 // 7200).astype(int))


def xgb_flags(fit, target):
    X, y = fit[cols].values.astype(float), fit.y.values
    mk = lambda y: XGBClassifier(n_estimators=300, max_depth=2, learning_rate=.05, subsample=.8, colsample_bytree=.8,
                                 scale_pos_weight=max(1.0, (y == 0).sum() / max(1, y.sum())), n_jobs=4, random_state=0)
    oof = np.zeros(len(fit))
    for i, j in oof_split(fit):
        oof[j] = mk(y[i]).fit(X[i], y[i]).predict_proba(X[j])[:, 1]
    m = mk(y).fit(X, y)
    return m.predict_proba(target[cols].values.astype(float))[:, 1] > np.quantile(oof[y == 0], Q)


def lof_flags(fit, target):
    X, y = fit[cols].values.astype(float), fit.y.values
    def score(tr, ev):
        sc = StandardScaler().fit(tr)
        return -LocalOutlierFactor(n_neighbors=35, novelty=True).fit(sc.transform(tr)).score_samples(sc.transform(ev))
    oof = np.full(len(fit), np.nan)
    for i, j in oof_split(fit):
        ib = i[y[i] == 0]
        jb = j[y[j] == 0]
        oof[jb] = score(X[ib], X[jb])
    thr = np.nanquantile(oof[y == 0], Q)
    return score(X[y == 0], target[cols].values.astype(float)) > thr


fit_new = train_new if len(train_new) else fit_old
both = pd.concat([fit_old, train_new]).reset_index(drop=True) if len(train_new) and not a.check_on_old else fit_old
xg, lo = xgb_flags(fit_new, te), lof_flags(fit_new, te)
xg_both = xgb_flags(both, te)
flags = {'rule foreign': fr(te), 'rule foreign|unknown': fu(te), 'rule foreign (recovered)': fr_rec(te),
         'rule foreign|unknown (recovered)': fu_rec(te),
         'PRIMARY cascade XGBoost': fr(te) | (gate(te) & xg), 'cascade LOF': fr(te) | (gate(te) & lo),
         'cascade XGBoost refit H5+H5c train': fr(te) | (gate(te) & xg_both),
         'XGBoost alone': xg, 'LOF alone': lo}


def wilson(k, n, z=1.96):
    if not n:
        return (np.nan, np.nan)
    ph = k / n; d = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / d; w = z * np.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / d
    return (round(c - w, 3), round(c + w, 3))


def table(sub):
    """sub: boolean mask over te = all benign test windows + attack windows of the units of one subset."""
    d = te[sub].reset_index(drop=True)
    rows = []
    for name, f in flags.items():
        f = f[sub]
        r = u.metrics(f.astype(float), d, .5)
        k = round(r.get('unit_recall', np.nan) * r.get('units', 0)) if r.get('units') else 0
        row = dict(detector=name, unit_recall=r.get('unit_recall'), units=r.get('units'), recall_CI95=wilson(k, r.get('units', 0)),
                   alerts_day=r.get('false_alerts_per_day'), window_recall=r.get('recall'), FPR=r['FPR'])
        for v in ('interleave', 'scan', 'slow'):
            m = (d.cls == 'attack:' + v).values
            row['units_' + v] = int(pd.Series(f[m]).groupby(d.unit.values[m]).any().sum()) if m.any() else 0
        rows.append(row)
    return d, pd.DataFrame(rows)


if a.check_on_old:      # no mechanic/vehicle design on H5: treat every attack as MAIN
    main_mask, ctrl_mask = np.ones(len(te), bool), np.zeros(len(te), bool)
else:
    main_mask = ((te.y == 0) | (te.workflow == 'mechanic_report')).values
    ctrl_mask = ((te.y == 0) | (te.workflow == 'vehicle_location')).values
dm, res = table(main_mask)
dc, res_c = table(ctrl_mask) if ctrl_mask.any() and (te[ctrl_mask].y == 1).any() else (None, None)

atk = dm[dm.y == 1]
share_unknown = float(((atk.pdp_unknown_count > 0) & (atk.pdp_foreign_any == 0)).mean()) if len(atk) else float('nan')
ben = dm[dm.y == 0]
benign_unknown = float(((ben.pdp_unknown_count > 0) & (ben.pdp_foreign_any == 0)).mean())
validity = dict(main_attack_windows_unknown_share=share_unknown, benign_windows_unknown_share=benign_unknown)
if ut is not None:
    ar = {json.loads(l)['request_id'] for l in open(u.CAMPAIGN / 'attacks-supp/adapter/requests.jsonl')}
    http = keep['http']
    inside, before = [], []
    for r in ut[~ut.group.str.startswith('train')].itertuples():
        q = http[(http.user == r.actor) & ~http.req_id.isin(ar)]
        inside.append(q.ts.between(r.u_start, r.u_start + 900).sum() / 15)
        before.append(q.ts.between(r.u_start - 7200, r.u_start - 3600).sum() / 60)
    validity.update(attacker_req_per_min_during=float(np.median(inside)), before=float(np.median(before)))
    validity['traffic_kept'] = validity['attacker_req_per_min_during'] >= .5 * validity['before']
validity['valid'] = bool(share_unknown >= .90 and validity.get('traffic_kept', True))

g = lambda n: res[res.detector == n].iloc[0]
P, F, FU = g('PRIMARY cascade XGBoost'), g('rule foreign'), g('rule foreign|unknown')
conds = dict(recall_ge_090=bool(P.unit_recall >= .90), alerts_le_20=bool(P.alerts_day <= 20),
             five_times_fewer=bool(FU.alerts_day >= 5 * max(P.alerts_day, 1) and P.unit_recall >= FU.unit_recall - .10),
             valid=validity['valid'])
claim = all(conds.values()) and not a.check_on_old

OUT.mkdir(parents=True, exist_ok=True)
res.to_csv(OUT / 'results_main.csv', index=False)
if res_c is not None:
    res_c.to_csv(OUT / 'results_control.csv', index=False)
sha = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
(OUT / 'summary.md').write_text(
    f'# H5c confirmatory {"(PIPELINE CHECK ON H5, NOT A RESULT)" if a.check_on_old else ""}\n\n## MAIN (mechanic_report units, evidence expired)\n\n'
    f'{u.mdt(res.round(3), False)}\n\n' + (f'## CONTROL (vehicle_location units)\n\n{u.mdt(res_c.round(3), False)}\n\n' if res_c is not None else '') +
    f'Conditions: {conds}\nML useful when evidence is missing (declared claim): {claim}\nValidity: {validity}\n'
    f'MAIN rows: foreign rule unit recall {F.unit_recall}; windows: {len(dm)} (attack {int(dm.y.sum())}); code sha256 {sha}\n')
print((OUT / 'summary.md').read_text())
if not a.check_on_old:
    (OUT / 'DONE').write_text(time.strftime('%FT%TZ', time.gmtime()) + ' ' + sha + '\n')
