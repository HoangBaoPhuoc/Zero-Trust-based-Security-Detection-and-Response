import json, sys, tempfile, unittest
from pathlib import Path
sys.dont_write_bytecode = True; H = Path(__file__).resolve().parent; sys.path[:0] = [str(H), str(H.parent/'tests')]
import attacks_b1 as p, adapter_b1 as ad, campaign_plan_v7 as v7
T0 = 1_800_000_000
def fake(n=30): return {i*12 + j: dict(owner=a, first_read=T0 - 40*3600 + i*60 if i % 5 else None) for i in range(n) for j, a in enumerate(v7.ACTORS)}
class Client:
    def __init__(s, out): s.out, s.t, s.rows, s.unit_setup, s.paths = Path(out), 0., [], {}, []
    def request(s, user, method, path, payload=None, phase='setup', **m):
        if phase == 'measurement' and m['unit_id'] not in s.unit_setup: s.t += 400; s.unit_setup[m['unit_id']] = dict(session_id=m['unit_id'], dashboard_end=s.t - 390, role_proof=True)
        s.paths.append((user, method, path, phase)); s.t += 1; return 200, {}, dict(start=s.t, end=s.t + .5)
    def record(s, r): s.rows.append(r)
    def last_outcome(s): return 'unauthorized_read_verified'
class B1(unittest.TestCase):
    def test_plan(s):
        P = fake(); U, T = p.build(T0, P); s.assertEqual(len(U), 40); last, pairs, used = {}, set(), []
        for x in U:
            s.assertGreaterEqual(x['start'], last.get(x['actor'], 0) + 600); last[x['actor']] = x['end']
            for v, k in T[x['unit_id']].items():
                s.assertNotEqual(v, x['actor']); s.assertEqual(P[int(k)]['owner'], v); s.assertNotIn((x['actor'], v), pairs); pairs.add((x['actor'], v)); used.append(k)
        s.assertEqual(len(used), len(set(used)))
    def test_smoke_pairs_and_reports_not_reused(s):
        P = fake(); U, T = p.build(T0, P); tk = [(x['actor'], v, k) for x in U for v, k in T[x['unit_id']].items()][:6]; U, T = p.build(T0, P, taken=tk); s.assertEqual(len(U), 40)
        new = [(x['actor'], v, k) for x in U for v, k in T[x['unit_id']].items()]; s.assertFalse({(a, v) for a, v, _ in tk} & {(a, v) for a, v, _ in new}); s.assertFalse({k for *_, k in tk} & {k for *_, k in new})
    def test_young_reports_refused(s):
        P = {k: dict(e, first_read=T0 - 3600) for k, e in fake().items()}; s.assertEqual(p.old_enough(P, T0), set())
        with s.assertRaises(SystemExit): p.build(T0, P)
    def test_adapter_reads_only_frozen_targets(s):
        U, T = p.build(T0, fake()); d = tempfile.mkdtemp(); c = Client(d); fx = {a: dict(vehicle_id='car-' + a, vin='x') for a in v7.ACTORS}
        vic = {u['unit_id']: u['victims'] if u['variant_group'].endswith('scan') else u['victim'] for u in U}
        r = ad.Runner(c, fx, vic, dict(requests_per_episode=4, gap_seconds=360), d, sleep=lambda x: None); r.targets = T
        for u in U:
            n = len(c.paths); res = r.run({k: u[k] for k in ('unit_id', 'pair_id', 'actor', 'workflow', 'variant_group', 'start', 'end')}); s.assertTrue(res['qa_passed'], res)
            new = c.paths[n:]; s.assertTrue(all(m == 'GET' for _, m, _, _ in new)); s.assertTrue(all(w == u['actor'] for w, _, _, _ in new))
            s.assertEqual({q.split('=')[1] for _, _, q, ph in new if ph == 'measurement'}, set(T[u['unit_id']].values()))
unittest.main()
