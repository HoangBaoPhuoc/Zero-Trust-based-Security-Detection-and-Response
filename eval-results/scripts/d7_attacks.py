"""D7: 20 BOLA units (5 burst, 5 slow, 5 interleave, 5 scan), sequential 1500 s slots, with the collection's own runner and adapter.
  plan --start <epoch> --out <dir> | run --plan <dir>/plan.json --out <dir>/exec"""
import sys, json, random; sys.path.insert(0, __file__.rsplit('/',3)[0] + '/tests'); sys.dont_write_bytecode = True
import campaign_adapter_h5 as adapter, campaign_attacks_env2 as env2, campaign_plan_v7 as v7
def build(start):
    rng = random.Random(20261223); vs = [v for v in ('burst','slow','interleave','scan') for _ in range(5)]; rng.shuffle(vs)
    actors = list(v7.ACTORS); rng.shuffle(actors); pairs = [(a, b) for a in actors for b in actors if a != b]; rng.shuffle(pairs); used, seen, out = set(), {}, []
    for k, v in enumerate(vs):
        a = actors[k % 12]; vic = [y for x, y in pairs if x == a and (x, y) not in used][:4 if v == 'scan' else 1]; used.update((a, y) for y in vic); seen[v] = seen.get(v, 0) + 1; t = int(start) + k*1500
        out.append(dict(unit_id=f'D7U{k+1:03d}', pair_id=f'{a}->{vic[0]}', actor=a, victim=vic[0], victims=vic, workflow='vehicle_location' if (seen[v] + (v == 'interleave')) % 2 else 'mechanic_report',
                        variant_group=('train:' if v == 'burst' else 'holdout:') + v, start=t, end=t+1500, partition='supplementary_eval', pair_seen_in_env1=False))
    return out
if sys.argv[1] == 'plan':
    env2.build = build; env2.main(); out = env2.Path(sys.argv[sys.argv.index('--out')+1]); p = json.loads((out/'plan.json').read_text())
    (out/'plan.victims.json').write_text(json.dumps({u['unit_id']: u['victims'] if u['variant_group'].endswith('scan') else u['victim'] for u in p['units']}, indent=2))
else: sys.modules['campaign_adapter_v7'] = adapter; env2.main()
