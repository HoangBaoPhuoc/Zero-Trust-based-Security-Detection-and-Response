"""Score B2 once. usage: score_b2.py <new out dir> <export dir> [...] --plan <plan dir> --hb <generator dir> --adapter <adapter dir> --to <epoch>
1) b1/score_b1.py unchanged: windows, ownership check, frozen XGBoost. 2) the frozen comparison Random Forest and simple rules on the same windows.
Also: caught in a window that really holds a read of the target ("strict"), and what each way does when an owner opens an old unopened report of their own."""
import argparse, collections, hashlib, json, subprocess, sys
from pathlib import Path
import joblib, numpy as np, pandas as pd
from scipy.stats import binomtest, chi2
H = Path(__file__).resolve().parent; R = H.parent; COOL = 900
def wilson(k, n): c, d = (k/n + 1.9208/n)/(1 + 3.8416/n), 1.96*(k/n*(1-k/n)/n + .9604/n**2)**.5/(1 + 3.8416/n); return [round(100*(c-d), 1), round(100*(c+d), 1)]
def flags(w, B):
    s = B['model'].predict_proba(w[B['features']].values.astype(float))[:, 1]; f = s > B['thr']
    p = np.r_[False, f[:-1]] & (w.user == w.user.shift()).values & (w.win.diff() == 1).values; return f & p if B['k'] == 2 else f
def main():
    p = argparse.ArgumentParser(); p.add_argument('out', type=Path); p.add_argument('export', nargs='+'); p.add_argument('--plan', type=Path, required=True); p.add_argument('--hb', type=Path, required=True); p.add_argument('--adapter', type=Path, required=True); p.add_argument('--to', type=float, required=True); a = p.parse_args()
    plan = json.loads((a.plan/'plan.json').read_text()); U = {u['unit_id']: u for u in plan['units']}; reads, objs = collections.defaultdict(list), collections.defaultdict(dict)
    for x in (json.loads(l) for f in a.adapter.rglob('requests.jsonl') for l in f.open()):
        if x.get('verified_label') == 'attack': reads[x['unit_id']].append(x['start']); objs[x['unit_id']][str(x['object_id'])] = str(x['object_id'])
    planned = json.loads((a.plan/'plan.targets.json').read_text()) if (a.plan/'plan.targets.json').exists() else {}; assert all(set(objs[k]) <= set(v.values()) for k, v in planned.items()), 'a unit read something outside its plan'
    ran = {k for k in U if objs.get(k)}; q = a.out.parent/(a.out.name + '-plan'); q.mkdir(parents=True); (q/'plan.json').write_text(json.dumps(plan)); (q/'plan.targets.json').write_text(json.dumps({k: objs.get(k, {}) for k in U}))
    subprocess.run([sys.executable, str(R/'b1/score_b1.py'), str(a.out), *a.export, '--units', str(q/'plan.json'), '--from', str(plan.get('start') or min(u['start'] for u in plan['units'])), '--to', str(a.to)], check=True, stdout=subprocess.DEVNULL)
    r = json.loads((a.out/'result.json').read_text()); w = pd.read_csv(a.out/'windows.csv.gz').sort_values(['user', 'win']).reset_index(drop=True); days = r['hours']/24; ben, unk, al = w.unit.isna(), w.authz == 'unknown', w.authz == 'alert'
    rfd = R/'results/rf-sosanh-20261226/model'; F = joblib.load(rfd/'model.joblib'); assert hashlib.sha256((rfd/'model.joblib').read_bytes()).hexdigest() == json.loads((rfd/'FROZEN.sha256').read_text())['results/rf-sosanh-20261226/model/model.joblib']
    X = joblib.load(R/'train/final-xgb-20261223/model.joblib'); assert int((flags(w, X) != w.ml).sum()) <= w.user.nunique(), 'window code differs'
    rf = pd.Series(flags(w, F), index=w.index); new = w.new_user_object_pair_count > 0; hist = new & (w.new_obj_popularity >= 1)
    late = json.loads((a.plan/'owners.json').read_text()); ev = [(x['actor'], x['start'], x['object_id']) for x in map(json.loads, (a.hb/'requests.jsonl').open()) if x.get('object_id') in late and x.get('http_code') == 200 and x['actor'] == late[x['object_id']]['owner']]
    first = {}
    for u, t, k in sorted(ev, key=lambda e: e[1]): first.setdefault(k, (u, t))
    late = [(u, t) for u, t in first.values() if min(u['start'] for u in plan['units']) <= t <= a.to - 600]; state = lambda k: U[k].get('object_state', U[k]['workflow']); pu = r['per_unit']
    valid = [k for k in U if k in ran and pu.get(k, {}).get('reads', 0) >= 1 and (pu[k]['all_unknown'] or not state(k).startswith('old'))]
    W = {'1 ownership check': al, '2 ownership check + XGBoost': al | unk & w.ml, '3 ownership check + Random Forest': al | unk & rf, '4 ownership check + history rule': al | unk & hist, '5 ownership check + any first opening': al | unk & new, '6 XGBoost alone (primary)': w.ml, '7 Random Forest alone': rf, '8 history rule alone': hist}
    out, hits = {}, {}
    for n, f in W.items():
        last, by = {}, collections.Counter()
        for x in w[ben & f].sort_values('end').itertuples():
            if x.end - last.get(x.user, -1e9) >= COOL: last[x.user] = x.end; by[x.user] += 1
        hit = set(w.unit[f & ~ben]) & set(valid); fw = w[f]; strict = {k for k in hit if any(((fw.user == U[k]['actor']) & (fw.t0 <= t) & (fw.end > t)).any() for t in reads[k])}; fa = sum(by.values()); kd, sd = {}, {}
        for k in valid:
            for g, d in ((U[k]['variant_group'].split(':')[1], kd), (state(k), sd)): c = d.setdefault(g, [0, 0]); c[0] += k in hit; c[1] += 1
        hits[n] = hit; out[n] = dict(caught=len(hit), units=len(valid), ci95=wilson(len(hit), len(valid)), caught_strict=len(strict), by_kind=kd, by_object=sd, missed=sorted(set(valid) - hit), false_alerts=fa, per_day=round(fa/days, 2), per_day_ci95=[round((chi2.ppf(.025, 2*fa)/2 if fa else 0)/days, 2), round(chi2.ppf(.975, 2*fa + 2)/2/days, 2)], by_user=dict(by),
                                     owner_first_openings_alerted=[sum(((fw.user == u) & (fw.t0 <= t) & (fw.end > t)).any() for u, t in late), len(late)])
    x, f = hits['6 XGBoost alone (primary)'], hits['7 Random Forest alone']; m = (len(x - f), len(f - x)); P = out['6 XGBoost alone (primary)']
    res = dict(hours=r['hours'], valid=len(valid), invalid=[k for k in U if k not in valid], verdicts={k: pu[k]['verdicts'] for k in valid}, opened_by_others_before=[k for k in valid if pu[k]['any_opened_before']], criterion=dict(rule='XGBoost alone: at least 80% of the valid units and at most 5 false alerts/day', met=bool(P['caught'] >= .8*P['units'] and P['per_day'] <= 5)),
               ways=out, xgb_vs_rf=dict(only_xgb=m[0], only_rf=m[1], mcnemar_exact_p=round(binomtest(m[0], sum(m)).pvalue, 4) if sum(m) else 1.0), rf_thr=F['thr'], xgb_thr=X['thr'])
    (a.out/'ket-qua-b2.json').write_text(json.dumps(res, indent=1, default=int)); print(json.dumps(res, indent=1, default=int))
if __name__ == '__main__': main()
