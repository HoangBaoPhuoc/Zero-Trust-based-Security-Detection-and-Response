#!/usr/bin/env python3
"""H6 pipeline (written 15/12/2026 BEFORE any H6 data exists). Same models, grid and selection rule as train/train.py.
  python train/h6.py freeze  --campaign <dir>   # needs data up to START+12h only: tune on VALIDATION, save models + sha256
  python train/h6.py score   --campaign <dir>   # opens the test phase (windows from START+14h) ONCE
  python train/h6.py check                      # pipeline check on H5b (no H6 data); writes train/h6-check, never train/h6
Splits (S = plan start): train = every earlier campaign + H6 windows before S+4h;  val = H6 S+4h..S+12h (holds the last 6 train-plan attack units);
unused = S+12h..S+14h (buffer);  test = H6 after S+14h.  Attack units are assigned by their first window.
CLAIM (fixed): rule+XGBoost catches >= 8 more test units than the history rule AND <= 5 false alerts/day."""
import hashlib, json, sys
from pathlib import Path
import numpy as np, pandas as pd
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent/'ml'))
import h5_v1 as h, uop_v8 as u
import train as T

orig_windows, orig_bounds = u.uop_windows, u.boundaries
BASE = T.DATA


def camp_windows(path, camp, start, out):
    """Windows of one H5b/H6-style campaign in the merged-dataset format."""
    u.uop_windows, u.boundaries = orig_windows, orig_bounds
    # Amendment 18/12 (before scoring): T_TEST was start + 6 h, which made uop_v8.build drop every burst unit after it.
    h.setup(path, out, dict(T_EVAL=start, T_VAL=start + 21600, T_TEST=4e9))
    wd = u.build(final=True)[0]
    wd = wd[wd.part.isin(['train', 'val', 'test'])].assign(camp=camp)
    wd = wd[wd.cls != 'context'].reset_index(drop=True)
    wd['unit'] = np.where(wd.y == 1, camp + ':' + wd.unit.astype(str), None)
    first = wd.t0.where(wd.y == 0, wd.groupby(wd.unit.fillna('-')).t0.transform('min'))
    wd['block'] = camp + '_' + (first // 7200).astype(int).astype(str)
    return wd, first


def make_load(campaign, camp, start, cut_train, cut_val, cut_test, out, with_test):
    base_load = T.load
    def load():
        d, feats = base_load()
        d['split'] = 'train'                      # every earlier campaign is training data
        d = d[~d.camp.eq(camp)]
        wd, first = camp_windows(campaign, camp, start, out)
        wd['split'] = np.select([first < cut_train, first < cut_val, first < cut_test], ['train', 'val', 'unused'], 'test')
        if not with_test:
            wd = wd[wd.split != 'test']
        keep = [c for c in d.columns if c in wd.columns]
        d = pd.concat([d, wd[keep]]).reset_index(drop=True)
        d = d[d.split != 'unused'].reset_index(drop=True)
        return d, feats
    return load


class Part(T.Part):
    """Fix 16/12 (before any H6 rerun data): false alerts per day use the time really covered by windows (union of
    [t0, t0+300 s) per campaign), not 2 h for every block, which overstated the days of partial blocks."""
    def __init__(self, d):
        super().__init__(d)
        self.days = covered_days(self.d)


def covered_days(d):
    total = 0.0
    for _, g in d.groupby('camp'):
        t = np.sort(g.t0.values.astype(float))
        total += 300 + np.minimum(np.diff(t), 300).sum()
    return total / 86400


def validity(campaign):
    """Declared in the H6 plan, same computation as ml/h5b_confirm.py: during test units the attacking account keeps
    >= half of the normal (non-attack) requests/min it had 1-2 h before (medians over units)."""
    http = u.load_all(None)[1]                  # u.CAMPAIGN was set by camp_windows
    plan = json.loads((Path(campaign)/'attacks-supp/plan.json').read_text())
    atk = {json.loads(l)['request_id'] for l in open(Path(campaign)/'attacks-supp/adapter/requests.jsonl')}
    inside, before = [], []
    for r in plan['units']:
        if r['start'] < plan['start'] + 14 * 3600:
            continue
        q = http[(http.user == r['actor']) & ~http.req_id.isin(atk)]
        inside.append(q.ts.between(r['start'], r['start'] + 900).sum() / 15)
        before.append(q.ts.between(r['start'] - 7200, r['start'] - 3600).sum() / 60)
    v = dict(during=float(np.median(inside)), before=float(np.median(before)))
    v['valid'] = v['before'] > 0 and v['during'] >= .5 * v['before']
    return v


def sha_files():
    """Everything that decides a score: models, pipeline, feature code and the training dataset (added 16/12)."""
    root = HERE.parent
    return list((HERE/'h6/models').glob('*.joblib')) + [HERE/'h6.py', HERE/'train.py', root/'ml/h5_v1.py',
            root/'ml/uop_v8.py', root/'ml/features_v2.py', root/'tests/phaseb_gate.py', BASE]


def plan_start(campaign):
    return json.loads((Path(campaign)/'attacks-supp/plan.json').read_text())['start']


def sha(paths):
    return {str(p.relative_to(HERE.parent)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)}


if __name__ == '__main__':
    mode = sys.argv[1]
    T.Part = Part
    if mode == 'check':
        camp, campaign = 'H5b', HERE.parent/'results/campaign-h5b-20261213T0827Z'
        s = plan_start(campaign); T.HERE = HERE/'h6-check'
        T.load = make_load(campaign, camp, s, s + 4 * 3600, s + 12 * 3600, s + 14 * 3600, T.HERE/'build', False)
        d, f = T.load()
        print(d.groupby(['camp', 'split']).size().unstack().fillna(0).astype(int).to_string())
        print(d[d.y == 1].groupby(['camp', 'split']).unit.nunique().unstack().fillna(0).astype(int).to_string())
        sys.exit()
    campaign = Path(sys.argv[sys.argv.index('--campaign') + 1]); s = plan_start(campaign)
    T.HERE = HERE/'h6'; (T.HERE/'models').mkdir(parents=True, exist_ok=True); (T.HERE/'results').mkdir(exist_ok=True)
    T.load = make_load(campaign, 'H6', s, s + 4 * 3600, s + 12 * 3600, s + 14 * 3600, T.HERE/'build', mode == 'score')
    if mode == 'freeze':
        if (T.HERE/'FROZEN.sha256').exists():
            sys.exit('already frozen')
        T.tune()
        files = sha_files()
        (T.HERE/'FROZEN.sha256').write_text(json.dumps(sha(files), indent=1))
        print('frozen', len(files), 'files')
    elif mode == 'score':
        frozen = json.loads((T.HERE/'FROZEN.sha256').read_text())
        assert frozen == sha(sha_files()), 'frozen files changed'
        T.test()
        t = pd.read_csv(T.HERE/'results/test.csv').set_index(['model', 'mode'])
        rule, x = t.loc[('rule history', 'rule')], t.loc[('XGBoost', 'rule+ML')]
        gain = int(x.caught - rule.caught)
        verdict = gain >= 8 and x.alerts_day <= 5
        msg = (f'CLAIM (rule+XGBoost >= 8 more units than rule, <= 5 false alerts/day): {verdict}. '
               f'rule {int(rule.caught)}/{int(rule.units)} @ {rule.alerts_day:.1f}/day; '
               f'rule+XGBoost {int(x.caught)}/{int(x.units)} @ {x.alerts_day:.1f}/day')
        ok = validity(campaign)
        msg += (f". Validity (attacker normal req/min {ok['during']:.2f} during vs {ok['before']:.2f} before): "
                + ('valid' if ok['valid'] else 'INVALID ROUND, the claim does not count'))
        (T.HERE/'results/CLAIM.txt').write_text(msg + '\n'); print(msg)
