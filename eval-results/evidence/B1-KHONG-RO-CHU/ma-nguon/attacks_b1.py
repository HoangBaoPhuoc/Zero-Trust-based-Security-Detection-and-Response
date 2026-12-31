"""B1: BOLA units on repair reports whose owner the system no longer knows (created > 24 h earlier).
  plan --start <epoch> --out <new dir> --ledger <hardbenign dir> [--ledger ...] [--per-variant 8]
  run  --plan <dir>/plan.json --out <dir>/exec      (same CAMPAIGN_* environment as D7)
Targets come from the benign generator's own ledgers, so the true owner is certain. A report first read by its owner at time t was created
before t; report ids only grow, so a report never read yet is old enough when its id is below that of a report first read > MIN_AGE ago."""
import argparse, collections, json, random, sys, time
from pathlib import Path
sys.dont_write_bytecode = True; HERE = Path(__file__).resolve().parent; sys.path[:0] = [str(HERE), str(HERE.parent/'tests')]
import campaign_plan_v7 as v7
VARIANTS, SLOT, ACTOR_GAP, MIN_AGE, SEED = ('burst', 'slow', 'interleave', 'scan', 'single'), 1500, 600, 26*3600, 20261224

def pool(ledgers):
    """report id -> dict(owner, first_read or None); merges the owner's reads with the generator's list of created reports."""
    P = {}
    for d in map(Path, ledgers):
        for l in (d/'requests.jsonl').open():
            try: r = json.loads(l)
            except ValueError: continue
            if r.get('object_kind') == 'report' and r.get('object_id') and r.get('http_code') == 200 and r['actor'] in v7.ACTORS and r.get('verified_label') == 'benign':
                k = int(r['object_id']); e = P.setdefault(k, dict(owner=r['actor'], first_read=r['start']))
                if e['owner'] != r['actor']: raise SystemExit(f'report {k} has two owners in the ledgers')
                e['first_read'] = min(e['first_read'], r['start'])
        s = d/'state.json'
        for a, x in (json.loads(s.read_text()) if s.exists() else {}).items():
            if a in v7.ACTORS and isinstance(x, dict):
                for k in x.get('reports', []): P.setdefault(int(k), dict(owner=a, first_read=None))
    return P

def old_enough(P, t):
    ids = [k for k, e in P.items() if e['first_read'] and e['first_read'] <= t - MIN_AGE]; top = max(ids, default=-1)
    return {k for k, e in P.items() if k in ids or (e['first_read'] is None and k <= top)} if ids else set()

def build(start, P, per=8, seed=SEED, taken=()):
    rng = random.Random(seed); vs = [v for v in VARIANTS for _ in range(per)]; rng.shuffle(vs); actors = list(v7.ACTORS); rng.shuffle(actors)
    used_pairs, used, last, out, targets = {(a, v) for a, v, _ in taken}, {int(k) for _, _, k in taken}, {}, [], {}
    for i, v in enumerate(vs):
        t = int(start) + i*SLOT; ok = old_enough(P, t) - used; need = 4 if v == 'scan' else 1; got = None
        for off in range(len(actors)):
            a = actors[(i + off) % len(actors)]
            if t < last.get(a, -1e18) + ACTOR_GAP: continue
            by = collections.defaultdict(list)
            for k in sorted(ok):
                if P[k]['owner'] != a and (a, P[k]['owner']) not in used_pairs: by[P[k]['owner']].append(k)
            if len(by) >= need:
                vic = rng.sample(sorted(by), need); got = a, {x: rng.choice(by[x]) for x in vic}; break
        if got is None: raise SystemExit(f'not enough old reports for unit {i+1}')
        a, tg = got; used_pairs.update((a, x) for x in tg); used.update(tg.values()); last[a] = t + SLOT; uid = f'B1U{i+1:03d}'; vic = list(tg)
        out.append(dict(unit_id=uid, pair_id=f'{a}->{vic[0]}', actor=a, victim=vic[0], victims=vic, workflow='mechanic_report',
                        variant_group=('train:' if v == 'burst' else 'holdout:') + v, start=t, end=t + SLOT, partition='b1_unknown_owner', pair_seen_in_env1=False))
        targets[uid] = {x: str(k) for x, k in tg.items()}
    return out, targets

def main():
    p = argparse.ArgumentParser(); s = p.add_subparsers(dest='cmd', required=True)
    q = s.add_parser('plan'); q.add_argument('--start', type=int, required=True); q.add_argument('--out', type=Path, required=True); q.add_argument('--ledger', action='append', required=True); q.add_argument('--per-variant', type=int, default=8)
    q.add_argument('--smoke', type=Path, help='plan directory of the uncounted smoke test: its pairs and reports are never used again')
    q = s.add_parser('run'); q.add_argument('--plan', type=Path, required=True); q.add_argument('--out', type=Path, required=True); a = p.parse_args()
    if a.cmd == 'run':
        import adapter_b1, campaign_attacks_env2 as env2; sys.modules['campaign_adapter_v7'] = adapter_b1; return env2.cmd_run(a)
    P = pool(a.ledger); taken = []
    if a.smoke:
        T = json.loads((a.smoke/'plan.targets.json').read_text()); taken = [(u['actor'], v, k) for u in json.loads((a.smoke/'plan.json').read_text())['units'] for v, k in T[u['unit_id']].items()]
    units, targets = build(a.start, P, a.per_variant, taken=taken); a.out.mkdir(parents=True, exist_ok=False)
    w = lambda n, x: (a.out/n).write_text(json.dumps(x, indent=2) + '\n')
    w('plan.json', dict(role='b1_unknown_owner', start=a.start, end=units[-1]['end'], seed=SEED, min_age_hours=MIN_AGE/3600, ledgers=a.ledger, units=units))
    w('plan.targets.json', targets); w('plan.victims.json', {u['unit_id']: u['victims'] if u['variant_group'].endswith('scan') else u['victim'] for u in units})
    print(len(units), 'units', dict(collections.Counter(u['variant_group'] for u in units)), 'targets', sum(map(len, targets.values())), 'never read by owner at planning', sum(P[int(k)]['first_read'] is None for t in targets.values() for k in t.values()),
          '|', time.strftime('%FT%TZ', time.gmtime(a.start)), '->', time.strftime('%FT%TZ', time.gmtime(units[-1]['end'])))
if __name__ == '__main__': main()
