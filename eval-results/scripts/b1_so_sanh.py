"""POST-HOC, written after the B1 score was seen: simple rules on the windows score_b1.py already scored. No model is run here.
Alert counting (15 min cooldown per user) is the same as score_b1.py. usage: b1_so_sanh.py > so-sanh-luat.json"""
import json, pandas as pd
from pathlib import Path
from scipy.stats import chi2
O = Path(__file__).resolve().parents[1]/'evidence/B1-KHONG-RO-CHU'; w = pd.read_csv(O/'windows.csv.gz'); r = json.loads((O/'result.json').read_text()); days = r['hours']/24
unk, new, ben = w.authz == 'unknown', w.new_user_object_pair_count > 0, w.unit.isna(); hist = new & (w.new_obj_popularity >= 1)
def ev(f):
    last, by = {}, {}
    for x in w[ben & f].sort_values('end').itertuples():
        if x.end - last.get(x.user, -1e9) >= 900: last[x.user] = x.end; by[x.user] = by.get(x.user, 0) + 1
    n = sum(by.values()); return dict(caught=len(set(w.unit[f & ~ben])), units=len(r['per_unit']), false_alerts=n, per_day=round(n/days, 2), per_day_ci95=[round((chi2.ppf(.025, 2*n)/2 if n else 0)/days, 2), round(chi2.ppf(.975, 2*n+2)/2/days, 2)], by_user=by)
R = {'ML (way 2)': w.ml, 'ownership check, ML where unknown (way 3)': unk & w.ml, 'history rule: new pair on an object someone else opened': hist, 'ownership check, history rule where unknown': unk & hist,
     'ownership check, any new pair where unknown': unk & new, 'ownership check, alert on every unknown': unk}
assert not (w.authz == 'alert').any(); k, d = ev(w.ml), r['ways']['ml_alone']; assert (k['caught'], k['false_alerts']) == (d['caught'], d['false_alerts'])
print(json.dumps(dict(note='post-hoc', hours=r['hours'], ways={n: ev(f) for n, f in R.items()}), indent=1, ensure_ascii=False))
