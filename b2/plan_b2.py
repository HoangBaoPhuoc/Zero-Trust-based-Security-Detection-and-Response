"""B2: a test set as varied as the training data. 72 units = 6 attack kinds x 12; in each kind 4 on vehicle locations, 4 on new reports, 4 on reports older than 24 h (owner no longer known; half of them never opened by anybody).
  plan_b2.py <out dir> --start <epoch> --never pool.json --never moi.json --state <generator state.json> --ledger <hardbenign dir> [...] --b1 <plan dir> [...] --avoid-vehicle <plan.json> [...] --smoke-report <id>
Never-opened reports not given to attackers are opened once by their owners (the generator's H5 behaviour, but on old reports)."""
import argparse, collections, json, random, sys, time
from pathlib import Path
sys.dont_write_bytecode = True; H = Path(__file__).resolve().parent; sys.path[:0] = [str(H.parent/'b1'), str(H.parent/'tests')]
import campaign_plan_v7 as v7, attacks_b1 as b1
KINDS, SLOT, GAP, MIN_AGE, SEED = ('burst', 'slow', 'interleave', 'scan', 'single', 'repeated'), 1500, 600, 25*3600, 20261226
STATES = ['vehicle']*4 + ['fresh']*4 + ['old_opened']*2 + ['old_never']*2      # per kind; `repeated` takes its object from an earlier unit: 4 vehicle, 4 fresh, 4 old

def build(start, never, opened, taken=(), veh_taken=(), seed=SEED):
    for s in range(seed, seed + 5000):
        r = _build(start, never, opened, taken, veh_taken, random.Random(s))
        if r: return r + (s,)
    raise SystemExit('no feasible plan')

def _build(start, never, opened, taken, veh_taken, rng):
    jobs = [(k, o) for k in KINDS for o in STATES]; rng.shuffle(jobs); actors = list(v7.ACTORS); rng.shuffle(actors)
    pairs, vehp, used, last, done, out, T = {tuple(p) for p in taken}, {tuple(p) for p in veh_taken}, set(), {}, [], [], {}
    for i, (kind, state) in enumerate(jobs):
        t = int(start) + i*SLOT; free = lambda a: t >= last.get(a, -1e18) + GAP; pick = None
        if kind == 'repeated':
            c = [x for x in done if free(x[0]) and x[3] == state]
            if not c: return None
            x = rng.choice(c); done.remove(x); a, vic, obj, state = x[0], [x[1]], x[2], x[3]
        else:
            need = 4 if kind == 'scan' else 1
            for off in range(len(actors)):
                a = actors[(i + off) % len(actors)]
                if not free(a): continue
                vs = [v for v in v7.ACTORS if v != a and (a, v) not in pairs and not (state == 'vehicle' and (a, v) in vehp)]; by = {}
                if state.startswith('old'):
                    P = never if state == 'old_never' else opened
                    for v in vs:
                        c = [k for k, e in sorted(P.items()) if k not in used and e['owner'] == v and e['old_from'] <= t]
                        if c: by[v] = c
                    vs = sorted(by)
                if len(vs) >= need: pick = rng.sample(vs, need); break
            if not pick: return None
            vic = pick; obj = {v: rng.choice(by[v]) for v in vic} if state.startswith('old') else None; pairs.update((a, v) for v in vic); used.update((obj or {}).values())
            if kind != 'scan': done.append((a, vic[0], obj, state))
        last[a] = t + SLOT; uid = f'B2U{i+1:03d}'
        if obj: T[uid] = {v: str(k) for v, k in obj.items()}
        out.append(dict(unit_id=uid, pair_id=f'{a}->{vic[0]}', actor=a, victim=vic[0], victims=vic, workflow='vehicle_location' if state == 'vehicle' else 'mechanic_report', variant_group=('train:' if kind == 'burst' else 'holdout:') + kind, start=t, end=t + SLOT, partition='b2', object_state=state, pair_seen_in_env1=False))
    return out, T, used

def owners(never, used, start, end, rng):
    return {k: dict(owner=e['owner'], due=rng.uniform(max(start, e['old_from']), end - 2*3600)) for k, e in sorted(never.items()) if k not in used and e['old_from'] < end - 2*3600}

def main():
    p = argparse.ArgumentParser(); p.add_argument('out', type=Path); p.add_argument('--start', type=int, required=True); p.add_argument('--state', type=Path, required=True); p.add_argument('--smoke-report', type=int, required=True)
    for n in ('never', 'ledger', 'b1', 'avoid-vehicle'): p.add_argument('--' + n, type=Path, action='append', required=True)
    a = p.parse_args(); J = lambda f: json.loads(Path(f).read_text())
    never = {int(k): dict(owner=e['owner'], old_from=e['created'] + MIN_AGE) for f in a.never for k, e in J(f).items()}; sm = never.pop(a.smoke_report)['owner']; st = J(a.state)
    gone = {int(k) for d in a.b1 for x in J(d/'plan.targets.json').values() for k in x.values()}; veh = {(u['actor'], v) for f in a.avoid_vehicle for u in J(f)['units'] if u['workflow'] == 'vehicle_location' for v in u['victims']}
    opened = {k: dict(owner=e['owner'], old_from=e['first_read'] + 26*3600) for k, e in b1.pool(a.ledger).items() if e['first_read'] and k not in gone and k not in never}
    sa = next(x for x in v7.ACTORS if x != sm and (x, sm) not in veh); units, T, used, seed = build(a.start, never, opened, [(sa, sm)], veh); end = units[-1]['end']; O = owners(never, used, a.start, end, random.Random(seed + 10**6))
    for x in st.values(): x['pending'] = []
    assert not {r for x in st.values() for r in x['reports']} & {str(k) for k in list(never) + [a.smoke_report]}, 'a never-opened report is in the generator list'
    for k, o in sorted(O.items(), key=lambda q: q[1]['due']): st[o['owner']]['pending'].append([str(k), o['due']])
    a.out.mkdir(parents=True); w = lambda d, n, x: (d/n).write_text(json.dumps(x, indent=2) + '\n'); vict = lambda U: {u['unit_id']: u['victims'] if u['variant_group'].endswith('scan') else u['victim'] for u in U}
    w(a.out, 'plan.json', dict(role='b2_varied_test', start=a.start, end=end, seed=seed, units=units)); w(a.out, 'plan.targets.json', T); w(a.out, 'plan.victims.json', vict(units)); w(a.out, 'owners.json', O); w(a.out, 'state0.json', st)
    d = a.out.parent/'smoke'; d.mkdir(); t = int(time.time()) + 420
    U = [dict(units[0], unit_id=f'B2S{i+1:03d}', pair_id=f'{sa}->{sm}', actor=sa, victim=sm, victims=[sm], workflow='mechanic_report', object_state='old_never', variant_group='holdout:' + k, start=t + i*600, end=t + i*600 + 1500) for i, k in enumerate(('single', 'repeated'))]
    w(d, 'plan.json', dict(role='smoke', units=U)); w(d, 'plan.targets.json', {u['unit_id']: {sm: str(a.smoke_report)} for u in U}); w(d, 'plan.victims.json', vict(U))
    f = lambda t: time.strftime('%d/%m %H:%MZ', time.gmtime(t)); c = collections.Counter((u['variant_group'].split(':')[1], u['object_state']) for u in units)
    print(len(units), 'units', f(a.start), '->', f(end), '| seed', seed, '| never-opened given to attackers', sum(int(k) in never for k in used), '| opened late by owners', len(O), '| reports in generator list', sum(len(x['reports']) for x in st.values()))
    for k in KINDS: print(' ', k, {s: c[k, s] for s in ('vehicle', 'fresh', 'old_opened', 'old_never')})
if __name__ == '__main__': main()
