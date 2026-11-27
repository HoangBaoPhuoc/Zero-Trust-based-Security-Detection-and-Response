import json
from pathlib import Path
import random
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_background_v7 as bg


class Clock:
    def __init__(self): self.t = 10000.
    def time(self): return self.t
    def monotonic(self): return self.t
    def sleep(self, seconds): self.t += seconds


class Client:
    def __init__(self, clock, codes=None):
        self.clock, self.logins, self.calls = clock, [], []
        self.codes = iter(codes or [])
    def login(self, actor): self.logins.append((actor, self.clock.time()))
    def request(self, actor, method, path, payload=None):
        self.calls.append((actor, method, path))
        code = next(self.codes, 200) if '/recent' in path else 200
        body = ([{'uuid': actor+'-car'}] if path == bg.OWN else
                {'posts': [{'id': 'public'}], 'id': 'own-new'})
        now = self.clock.time()
        return code, body, dict(actor=actor, method=method, path=path, start=now, end=now,
                               http_code=code, request_id=str(len(self.calls)), verified_label='benign')


class BackgroundTests(unittest.TestCase):
    def test_n3_reads_own_vehicle_only_at_attack_pace(self):
        clock = Clock(); client = Client(clock); ledger = []
        actor = bg.Actor('victim01', client, ledger.append, random.Random(1), clock)
        for _ in range(bg.N3_EVERY * 4 + 20):
            actor.step()
            clock.sleep(10)
        n3 = [r for r in ledger if r['scenario'] == 'n3_benign_anomaly']
        self.assertGreaterEqual(len(n3), 2 * bg.N3_READS)
        self.assertTrue(all(r['path'].endswith('victim01-car/location') for r in n3))   # own vehicle only
        gaps = sorted({round(b['start'] - a['start']) for a, b in zip(n3, n3[1:]) if b['start'] - a['start'] < 100})
        self.assertTrue(any(g <= 3 for g in gaps) and any(55 <= g <= 70 for g in gaps), gaps)   # both burst and slow pace seen

    def test_rolling_schedules_all_actors_eight_hours(self):
        # This test steps all actors from ONE thread on a shared fake clock, so a real 60 s n3 pause would stall the others.
        # The real runner uses one thread per actor; pace is exercised separately in test_n3_*.
        saved, bg.N3_PACE = bg.N3_PACE, {'burst': 2, 'slow': 2}
        self.addCleanup(setattr, bg, 'N3_PACE', saved)
        clock = Clock()
        client = Client(clock)
        ledger = []
        actors = [bg.Actor(a, client, ledger.append, random.Random(i), clock) for i, a in enumerate(bg.ACTORS)]
        start = clock.time()
        while clock.time()-start < 8*3600:
            for actor in actors: actor.step()
            clock.sleep(10)
        for actor in bg.ACTORS:
            own = [r['start'] for r in ledger if r['actor'] == actor and r['path'] == bg.OWN]
            self.assertGreaterEqual(len(own), 8)
            self.assertLessEqual(max(b-a for a, b in zip(own, own[1:])), 3600)
            self.assertGreater(len(set(round(b-a) for a, b in zip(own, own[1:]))), 1)
            logins = [t for name, t in client.logins if name == actor]
            self.assertLessEqual(max(b-a for a, b in zip(logins, logins[1:])), 900)
            calls = [start]+[r['start'] for r in ledger if r['actor'] == actor]+[clock.time()]
            self.assertLessEqual(max(b-a for a, b in zip(calls, calls[1:])), 300)
            self.assertEqual({r['scenario'] for r in ledger if r['actor'] == actor}, set(bg.MIX))
        self.assertTrue(all(r['verified_label'] == 'benign' for r in ledger))
        self.assertTrue(all('/vehicle/' not in p or p == bg.OWN or a+'-car' in p for a, m, p in client.calls))

    def test_persistent_setup_401_stops_after_three(self):
        clock = Clock(); client = Client(clock, [401]*5); ledger = []
        actor = bg.Actor('victim01', client, ledger.append, random.Random(1), clock)
        with self.assertRaisesRegex(RuntimeError, 'Persistent community 401'): actor.step()
        self.assertEqual(sum('/recent' in p for _, _, p in client.calls), 3)
        self.assertEqual(len(ledger), 4)

    def test_only_setup_retries(self):
        clock = Clock(); client = Client(clock, [401, 200, 401]); ledger = []
        actor = bg.Actor('victim01', client, ledger.append, random.Random(1), clock)
        actor.step()
        with self.assertRaisesRegex(RuntimeError, 'HTTP 401'): actor.step()
        self.assertEqual(len(ledger), 4)

    def test_156_hour_plan_balances_chunks(self):
        p = bg.plan(156, 8)
        self.assertEqual(p['chunks'], 20)
        self.assertTrue(6 <= p['chunk_hours'] <= 8)
        self.assertEqual(len(p['own_list_interval_samples_seconds']), 12)
        self.assertEqual(bg.plan(156, 6)['chunks'], 26)
        with self.assertRaises(ValueError): bg.plan(9, 6)

    def test_login_respects_declared_measurement_windows(self):
        clock = Clock(); client = Client(clock); ledger = []
        client.setup_allowed = lambda actor, now: not 10600 <= now < 10700
        actor = bg.Actor('victim01', client, ledger.append, random.Random(1), clock)
        actor.step()
        clock.t = 10600
        actor.step()
        self.assertEqual(len(client.logins), 1)
        clock.t = 10700
        actor.step()
        self.assertEqual(len(client.logins), 2)
        clock.t = 11500
        client.setup_allowed = lambda *args: False
        with self.assertRaisesRegex(RuntimeError, 'safe relogin slot'): actor.step()

    def test_setup_guard_includes_login_and_window_washout(self):
        client = bg.Client({'measurement_windows': [dict(actor='victim01', start=1000, end=1300)]}, '/tmp')
        self.assertTrue(client.setup_allowed('victim02', 900))
        self.assertFalse(client.setup_allowed('victim01', 600))
        self.assertTrue(client.setup_allowed('victim01', 1300))


class ResilienceTests(unittest.TestCase):
    def test_short_outage_recovers_and_logs_no_private_error(self):
        import tempfile
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); stop = threading.Event()
            manager = bg.Outages(tmp, stop, clock)
            start = clock.time()
            def action():
                if clock.time()-start < 125:
                    raise ConnectionError('private-cookie-value')
                return 'ready'
            self.assertEqual(manager.run('loki', action), 'ready')
            self.assertFalse(stop.is_set())
            content = (Path(tmp)/'outages.jsonl').read_text()
            events = [json.loads(line) for line in content.splitlines()]
            self.assertEqual(events[0]['event'], 'start')
            self.assertEqual(events[-1]['event'], 'recovered')
            self.assertNotIn('private-cookie-value', content)
            delays = [e['delay_seconds'] for e in events if e['event'] == 'retry']
            self.assertEqual(delays[:4], [5, 10, 20, 40])
            self.assertTrue(all(d <= 60 for d in delays))

    def test_long_outage_stops_at_budget(self):
        import tempfile
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); stop = threading.Event(); start = clock.time()
            manager = bg.Outages(tmp, stop, clock)
            def action(): raise TimeoutError('private')
            with self.assertRaises(bg.OutageExpired): manager.run('kubectl', action)
            self.assertTrue(stop.is_set())
            self.assertEqual(clock.time()-start, 1800)
            self.assertEqual(json.loads((Path(tmp)/'outages.jsonl').read_text().splitlines()[-1])['event'], 'expired')

    def test_other_services_do_not_reset_outage_budget(self):
        import tempfile
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); manager = bg.Outages(tmp, threading.Event(), clock)
            manager.note('kubectl', TimeoutError())
            clock.sleep(1790)
            manager.run('loki', lambda: True)
            clock.sleep(10)
            with self.assertRaises(bg.OutageExpired): manager.check()

    def test_permanent_error_is_not_retried(self):
        import tempfile
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); manager = bg.Outages(tmp, threading.Event(), clock)
            def action(): raise ValueError('schema or policy mismatch')
            with self.assertRaises(ValueError): manager.run('loki', action)
            self.assertEqual(clock.time(), 10000)
            self.assertFalse((Path(tmp)/'outages.jsonl').exists())

    def test_signal_interrupts_retry_wait(self):
        import tempfile
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); stop = threading.Event()
            def wait(seconds): stop.set()
            manager = bg.Outages(tmp, stop, clock, wait)
            def action(): raise ConnectionError()
            with self.assertRaises(bg.RunnerStopped): manager.run('loki', action)
            self.assertEqual(clock.time(), 10000)

    def test_worker_restarts_with_fresh_login_after_401(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); client = Client(clock, [401]*3)
            runner = bg.Background(client, tmp, actors=['victim01'], clock=clock)
            actor = runner.actors[0]
            def wait(seconds):
                clock.sleep(seconds)
                if actor.cycle >= 2: runner.stop.set()
            runner.wait = wait
            runner.set_chunk('c0001-campaign-v7')
            runner.worker(actor)
            restarts = [json.loads(line) for line in (Path(tmp)/'restarts.jsonl').read_text().splitlines()]
            self.assertEqual(len(restarts), 1)
            self.assertEqual(restarts[0]['actor'], 'victim01')
            self.assertEqual(restarts[0]['chunk_id'], 'c0001-campaign-v7')
            self.assertEqual(len(client.logins), 2)
            self.assertTrue(actor.ready)

    def test_worker_retry_limit_is_three_then_wait_next_chunk(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); client = Client(clock, [401]*100)
            runner = bg.Background(client, tmp, actors=['victim01'], clock=clock)
            paused = []
            def wait(seconds):
                clock.sleep(seconds)
                if runner.states['victim01'] == 'paused_until_next_chunk':
                    paused.append(not runner.stop.is_set())
                    runner.stop.set()
            runner.wait = wait
            runner.worker(runner.actors[0])
            records = [json.loads(line) for line in (Path(tmp)/'restarts.jsonl').read_text().splitlines()]
            self.assertEqual([r['attempt'] for r in records], [1, 2, 3])
            self.assertEqual([r['backoff_seconds'] for r in records], [5, 10, 20])
            self.assertEqual(len(client.logins), 4)
            self.assertEqual(paused, [True])

    def test_bff_transport_outage_recovers_before_worker_restart(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock()
            class Flaky(Client):
                def request(self, *args, **kwargs):
                    code, body, row = super().request(*args, **kwargs)
                    if self.clock.time() < 10060:
                        code = row['http_code'] = 0
                    return code, body, row
            client = Flaky(clock)
            runner = bg.Background(client, tmp, actors=['victim01'], clock=clock)
            actor = runner.actors[0]
            def wait(seconds):
                clock.sleep(seconds)
                if actor.cycle >= 2: runner.stop.set()
            runner.wait = wait
            runner.outages.wait = wait
            runner.worker(actor)
            self.assertTrue(actor.ready)
            events = [json.loads(line) for line in (Path(tmp)/'outages.jsonl').read_text().splitlines()]
            self.assertEqual(events[-1]['event'], 'recovered')
            self.assertLess(events[-1]['duration_seconds'], 1800)
            self.assertEqual(len(client.logins), 2)

    def test_heartbeat_every_30_seconds_counts_workers_and_requests(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); runner = bg.Background(Client(clock), tmp, actors=['victim01'], clock=clock)
            runner.states['victim01'] = 'running'
            runner.set_chunk('c0007-campaign-v7')
            runner.record(dict(start=clock.time()))
            clock.sleep(29); runner.heartbeat()
            self.assertEqual(json.loads((Path(tmp)/'heartbeat.json').read_text())['time'], 10000)
            clock.sleep(1); runner.heartbeat()
            heartbeat = json.loads((Path(tmp)/'heartbeat.json').read_text())
            self.assertEqual(heartbeat['time'], 10030)
            self.assertEqual(heartbeat['current_chunk'], 'c0007-campaign-v7')
            self.assertEqual(heartbeat['requests_last_hour'], 1)
            self.assertEqual(heartbeat['workers_alive'], 1)
            self.assertEqual(heartbeat['requests_per_hour'], {'0': 1})
            clock.sleep(3600); runner.heartbeat()
            self.assertEqual(json.loads((Path(tmp)/'heartbeat.json').read_text())['requests_last_hour'], 0)

    def test_failed_operation_time_counts_toward_outage_limit(self):
        import tempfile
        import threading
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); stop = threading.Event()
            manager = bg.Outages(tmp, stop, clock)
            def slow():
                clock.sleep(1801)
                raise TimeoutError()
            with self.assertRaises(bg.OutageExpired): manager.run('kubectl', slow)
            self.assertTrue(stop.is_set())
            self.assertEqual(clock.time(), 11801)

    def test_paused_worker_reactivates_only_at_next_chunk_and_logs_restart(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            clock = Clock(); client = Client(clock, [401]*12)
            runner = bg.Background(client, tmp, actors=['victim01'], clock=clock)
            runner.set_chunk('c0001-campaign-v7')
            actor = runner.actors[0]
            revived = []
            def wait(seconds):
                clock.sleep(seconds)
                if runner.states['victim01'] == 'paused_until_next_chunk':
                    self.assertFalse(runner.stop.is_set())
                    runner.set_chunk('c0002-campaign-v7')
                    revived.append(True)
                if actor.cycle >= 2: runner.stop.set()
            runner.wait = wait
            runner.worker(actor)
            records = [json.loads(line) for line in (Path(tmp)/'restarts.jsonl').read_text().splitlines()]
            self.assertEqual(len(records), 4)
            self.assertEqual(records[-1]['reason'], 'next_chunk_after_pause')
            self.assertEqual(records[-1]['chunk_id'], 'c0002-campaign-v7')
            self.assertEqual(len(client.logins), 5)
            self.assertEqual(revived, [True])
