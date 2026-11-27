import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_adapter_v5 as a
import campaign_plan_v5 as c


class Clock:
    def __init__(self): self.t = 1000.0
    def now(self): return self.t
    def sleep(self, s): self.t += s


class FakeClient:
    def __init__(self, clock, bad=False):
        self.clock, self.bad, self.calls, self.unit_setup, self.config = clock, bad, [], {}, {'mechanic_api': 'x'}
        self.sess, self.recorded, self._outcome = 0, [], None
    def record(self, row):
        self.recorded.append(row)
        self._outcome = row.get('_outcome', self._outcome)
    def last_outcome(self):
        return self._outcome
    def request(self, user, method, path, payload=None, phase='setup', **meta):
        self.clock.t += .1
        row = dict(entity=user, method=method, path=path, phase=phase, start=self.clock.t, end=self.clock.t + .01, **meta)
        self.calls.append((user, method, path, phase))
        if phase == 'measurement':
            if meta['unit_id'] not in self.unit_setup:
                self.sess += 1
                self.clock.t += 0.2; end = self.clock.t
                self.clock.sleep(360)
                self.unit_setup[meta['unit_id']] = dict(session_id='s%d' % self.sess, dashboard_end=end, role_proof=True)
                row['start'] = self.clock.t
            row['actual_outcome'] = 'application_error' if self.bad else 'unauthorized_read_verified'
            return 200, {}, {k: v for k, v in row.items() if k != 'actual_outcome'} | {'_outcome': row['actual_outcome']}
        if path == '/workshop/api/mechanic/':
            return 200, {'mechanics': [{'mechanic_code': 'M1'}]}, row
        if path == a.CREATE_PATH:
            return 200, {'response_from_mechanic_api': {'id': 7}}, row
        return 200, {}, row


def unit(workflow='vehicle_location', variant='train:burst', actor='victim01', n='U001'):
    return dict(unit_id=n, pair_id=actor + '->victim02', actor=actor, workflow=workflow, variant_group=variant)


def runner(bad=False):
    clock = Clock(); tmp = tempfile.mkdtemp()
    fixtures = {x: dict(vehicle_id=x + '-id', vin=x + '-vin', email=x + '@ztlab.local') for x in c.ACTORS}
    r = a.UnitRunner(FakeClient(clock, bad), fixtures, {'U001': 'victim02', 'U002': 'victim02'},
                     dict(requests_per_episode=4, gap_seconds=360), tmp, clock.now, clock.sleep)
    return r, clock


class Unit(unittest.TestCase):
    def test_vehicle_unit_reads_victim_object_with_pattern(self):
        r, clock = runner(); t0 = clock.now()
        res = r.run(unit(variant='holdout:slow'))
        m = [x for x in r.client.calls if x[3] == 'measurement']
        self.assertEqual(len(m), 4)
        self.assertTrue(all(x[0] == 'victim01' and x[2] == '/identity/api/v2/vehicle/victim02-id/location' for x in m))
        self.assertGreaterEqual(clock.now() - t0, 360 + 180)
        self.assertEqual(res['status'], 'verified'); self.assertTrue(res['qa_passed'])
        rec = r.client.recorded                      # every measured request must be persisted with its origin label
        self.assertEqual(len(rec), 4)
        self.assertTrue(all(x['phase'] == 'measurement' and x['verified_label'] == 'attack' and x['owner'] == 'victim02'
                            for x in rec))
        self.assertTrue(all(res['reset_verified'].values()))
        self.assertEqual(set(res['reset_verified']), set(c.RESETS))

    def test_mechanic_unit_victim_creates_report_attacker_reads_it(self):
        r, _ = runner()
        res = r.run(unit(workflow='mechanic_report'))
        setup = [x for x in r.client.calls if x[3] == 'setup']
        self.assertTrue(all(x[0] == 'victim02' for x in setup))
        self.assertTrue(any(x[2] == a.CREATE_PATH for x in setup))
        rec_setup = [x for x in r.client.recorded if x['phase'] == 'setup']
        self.assertEqual({x['path'] for x in rec_setup}, {'/workshop/api/mechanic/', a.CREATE_PATH})   # setup rows persisted
        self.assertTrue(all(x['verified_label'] == 'excluded_setup' and x['entity'] == 'victim02' for x in rec_setup))
        m = [x for x in r.client.calls if x[3] == 'measurement']
        self.assertTrue(all(x[2] == '/workshop/api/mechanic/mechanic_report?report_id=7' for x in m))
        self.assertTrue(res['qa_passed'])

    def test_pair_cannot_be_repeated(self):
        r, _ = runner(); r.run(unit())
        with self.assertRaises(RuntimeError):
            r.run(unit(n='U001'))

    def test_wrong_victim_rejected(self):
        r, _ = runner()
        with self.assertRaises(ValueError):
            r.run(dict(unit(), pair_id='victim01->victim09'))

    def test_unverified_response_fails_qa_not_silently_passes(self):
        r, _ = runner(bad=True); res = r.run(unit())
        self.assertFalse(res['qa_passed']); self.assertIn('measured response not verified', res['qa_reasons'])

    def _with_process(self, name):
        import subprocess, time
        d = tempfile.mkdtemp(); script = Path(d) / name
        script.write_text('import time\ntime.sleep(30)\n')
        proc = subprocess.Popen([sys.executable, str(script)])
        time.sleep(0.5)
        return proc

    def test_isolation_guard_blocks_foreign_generators_but_not_the_campaign_group(self):
        foreign = self._with_process('thesis_collection_v5.py')
        try:
            with self.assertRaises(RuntimeError):
                a.campaign_isolation()
        finally:
            foreign.kill(); foreign.wait()
        own = self._with_process('campaign_background_v5.py')
        try:
            a.campaign_isolation()          # must not raise
        finally:
            own.kill(); own.wait()


if __name__ == '__main__':
    unittest.main()
