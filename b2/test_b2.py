import json, random, sys, tempfile, unittest, collections
from pathlib import Path
sys.dont_write_bytecode = True; H = Path(__file__).resolve().parent; sys.path[:0] = [str(H), str(H.parent/'b1'), str(H.parent/'tests')]
import plan_b2 as p, attacks_b2 as ad, campaign_plan_v7 as v7
A = 1_800_000_000; nev = lambda: {1000 + i: dict(owner=v7.ACTORS[i % 12], old_from=A - 9e4 if i < 23 else A + 5e4) for i in range(62)}; opn = lambda: {3000 + i: dict(owner=v7.ACTORS[i % 12], old_from=A - 9e4) for i in range(120)}
class Client:
    config = dict(mechanic_api='x')
    def __init__(s): s.t, s.unit_setup, s.paths, s.n = 0., {}, [], 9000
    def request(s, user, method, path, payload=None, phase='setup', **m):
        if phase == 'measurement' and m['unit_id'] not in s.unit_setup: s.t += 400; s.unit_setup[m['unit_id']] = dict(session_id=m['unit_id'], dashboard_end=s.t - 390, role_proof=True)
        s.paths.append((user, method, path, phase)); s.t += 1; s.n += method == 'POST'
        return 200, dict(mechanics=[dict(mechanic_code='m')]) if path.endswith('/mechanic/') else dict(response_from_mechanic_api=dict(id=s.n, sent=True)), dict(start=s.t, end=s.t + .5)
    def record(s, r): pass
    def last_outcome(s): return 'unauthorized_read_verified'
class T(unittest.TestCase):
    def test_plan(s):
        N, O = nev(), opn(); U, G, used, seed = p.build(A, N, O, [('victim01', 'victim02')], [('victim03', 'victim04')]); s.assertEqual(len(U), 72); last, pairs, first = {}, set(), {}
        c = collections.Counter((u['variant_group'].split(':')[1], u['object_state']) for u in U)
        for k in p.KINDS: s.assertEqual((c[k, 'vehicle'], c[k, 'fresh'], c[k, 'old_opened'] + c[k, 'old_never']), (4, 4, 4))
        for u in U:
            uid, a, kind = u['unit_id'], u['actor'], u['variant_group'].split(':')[1]; s.assertGreaterEqual(u['start'], last.get(a, 0) + 600); last[a] = u['end']; s.assertEqual(uid in G, u['object_state'].startswith('old'))
            for v in u['victims']:
                s.assertNotEqual(a, v); s.assertNotEqual((a, v), ('victim01', 'victim02')); s.assertFalse(u['object_state'] == 'vehicle' and (a, v) == ('victim03', 'victim04'))
                if uid in G: k = int(G[uid][v]); P = N if u['object_state'] == 'old_never' else O; s.assertEqual(P[k]['owner'], v); s.assertLessEqual(P[k]['old_from'], u['start'])
                if kind == 'repeated': s.assertEqual(first[a, v], (u['object_state'], G.get(uid)))
                else: s.assertNotIn((a, v), pairs); pairs.add((a, v)); first[a, v] = (u['object_state'], G.get(uid)) if kind != 'scan' else None
        flat = [k for u in U if not u['variant_group'].endswith('repeated') for k in G.get(u['unit_id'], {}).values()]; s.assertEqual(len(flat), len(set(flat)))
        W = p.owners(N, used, A, U[-1]['end'], random.Random(0)); s.assertFalse(set(W) & used); s.assertTrue(all(o['due'] >= N[k]['old_from'] for k, o in W.items()))
        # run every unit against a fake client: attacker reads only, exact targets, repeated hits the same object
        c = Client(); fx = {a: dict(vehicle_id='car-' + a, vin='x') for a in v7.ACTORS}; vic = {u['unit_id']: u['victims'] if u['variant_group'].endswith('scan') else u['victim'] for u in U}
        r = ad.Runner(c, fx, vic, dict(requests_per_episode=4, gap_seconds=360), tempfile.mkdtemp(), sleep=lambda x: None); r.targets = G; hit = {}
        for u in U:
            n = len(c.paths); res = r.run({k: u[k] for k in ('unit_id', 'pair_id', 'actor', 'workflow', 'variant_group', 'start', 'end')}); s.assertTrue(res['qa_passed'], (u, res)); m = [x for x in c.paths[n:] if x[3] == 'measurement']; kind = u['variant_group'].split(':')[1]
            s.assertTrue(all(x[0] == u['actor'] and x[1] == 'GET' for x in m)); s.assertEqual(len(m), dict(single=1, repeated=3).get(kind, 4)); obj = {x[2] for x in m}
            if u['unit_id'] in G: s.assertEqual({o.split('=')[1] for o in obj}, set(G[u['unit_id']].values()))
            if kind == 'repeated': s.assertEqual(obj, hit[u['actor'], u['victim']])
            else: hit[u['actor'], u['victim']] = obj
unittest.main()
